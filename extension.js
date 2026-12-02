const vscode = require('vscode');
const https = require('https');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const DEFAULT_API_URL = 'https://analytics.dugganusa.com/api/v1';
const REGISTER_URL = 'https://analytics.dugganusa.com/stix/register';
const PRICING_URL = 'https://analytics.dugganusa.com/pricing';

// The ONLY host this extension talks to. A settings value (even a user-level one) pointing anywhere
// else is refused outright: no request is made, so neither the key nor indicator values leave.
const ALLOWED_API_HOSTS = new Set(['analytics.dugganusa.com']);
const MAX_LOOKUPS_PER_SCAN_LIMIT = 25; // hard upper bound on dugganusa.maxLookupsPerScan
const SECRET_KEY_NAME = 'dugganusa.apiKey';

// Tiers whose key may call REST /search/correlate (requireTier('professional') on the server).
const PRO_TIERS = new Set(['pro', 'professional', 'enterprise', 'custom', 'internal']);

const LOOKUP_TIMEOUT_MS = 15000; // measured API latency 0.5-4s; see CHANGELOG 1.0.0
const CACHE_TTL_MS = 5 * 60 * 1000; // successes only; failures are never cached
const TIER_TTL_MS = 10 * 60 * 1000;
const TIER_RETRY_MS = 60 * 1000; // a failed tier check is retried sooner
const MINUTE_LIMIT_BACKOFF_MS = 60 * 1000;

// Automatic per-scan caps on lookups that use the key's daily allowance. CVE lookups (public
// CISA KEV search) and cached answers do not count.
const AUTO_CAP_PRO = 20;
const AUTO_CAP_FREE = 5;
const WORKSPACE_MULTIPLIER_PRO = 10;
const WORKSPACE_MULTIPLIER_FREE = 2;

// Scanning: the text is split into host-like tokens (linear, no backtracking) and each WHOLE token
// is classified. A regex run over the raw text was quadratic on dotted runs ("1.1.1.1..." froze the
// extension host) and truncated hosts ("login.microsoftonline.com.evil-c2.top" became
// "login.microsoftonline.com"). A token is either checked whole or not at all.
const TOKEN_RE = /[A-Za-z0-9._-]+/g;
const CVE_RE = /CVE-\d{4}-\d{4,7}(?![0-9])/gi; // literal prefix: linear
const MAX_SCAN_CHARS = 1024 * 1024; // only the first 1 MB of a file is scanned; the rest is reported
const MAX_HOST_LEN = 253;
// TLDs scanned automatically. Code-file extensions that are also TLDs (md, py, sh, rs, pl, ...) are
// left out on purpose. Right-click lookup accepts any TLD.
const SCAN_TLDS = new Set(['com', 'net', 'org', 'io', 'ai', 'dev', 'xyz', 'info', 'biz', 'co', 'me', 'app', 'cloud',
  'online', 'site', 'tech', 'ru', 'cn', 'ir', 'kp']);
const IPV4_TOKEN_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
const LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

const MAX_TOKEN_LEN = 4096; // longer tokens are never a whole indicator; their parts are still scanned

function isEdgeChar(c) { return c === '.' || c === '-' || c === '_'; }

/** Trim leading/trailing '.', '-', '_' with an index loop (no regex). Returns [start, end). */
function trimEdges(tok, from = 0, to = tok.length) {
  let a = from;
  let b = to;
  while (a < b && isEdgeChar(tok[a])) a++;
  while (b > a && isEdgeChar(tok[b - 1])) b--;
  return [a, b];
}

/** Classify one trimmed WHOLE token, or null. Never returns a substring of it. */
function classifyToken(tok) {
  if (typeof tok !== 'string' || tok.length > MAX_TOKEN_LEN) return null; // length FIRST
  const [a, b] = trimEdges(tok);
  const t = tok.slice(a, b);
  if (!t || t.length > 300) return null;
  if (IPV4_TOKEN_RE.test(t)) return ipv4Octets(t) ? { value: t, type: 'ipv4' } : null;
  if (t.length === 64 && /^[a-f0-9]{64}$/i.test(t)) return { value: t, type: 'sha256' };
  if (t.length > MAX_HOST_LEN || t.indexOf('.') < 0) return null;
  const labels = t.toLowerCase().split('.');
  if (labels.length < 2 || labels.some((l) => !LABEL_RE.test(l))) return null;
  const tld = labels[labels.length - 1];
  if (tld === 'onion') return (labels.length === 2 && /^[a-z2-7]{56}$/.test(labels[0])) ? { value: t, type: 'onion' } : null;
  if (!SCAN_TLDS.has(tld)) return null;
  if (labels.slice(0, -1).every((l) => /^\d+$/.test(l))) return null; // "1.2.com"-style noise
  return { value: t, type: 'domain' };
}

/**
 * Every candidate in one token: the whole token (any type, tokens up to MAX_TOKEN_LEN), plus IPv4
 * addresses and SHA256 hashes found in its sub-parts (`<sha256>.exe`, `<sha256>-dropper`,
 * `a.b.c.d-e.f.g.h`), for tokens of ANY length. Domains come only from the whole token, so a host
 * is never cut down to a shorter, different host. The part scan is one linear pass per separator set
 * with no count cap, so nothing in a token is silently dropped; total work is bounded by the 1 MB
 * file cap. Returns [{ value, type, offset }].
 */
function tokenCandidates(tok) {
  const out = [];
  const whole = classifyToken(tok); // null for tokens over MAX_TOKEN_LEN (never a host that long)
  if (whole) out.push({ ...whole, offset: tok.indexOf(whole.value) });
  // IPv4 parts: split on '-' and '_' only ('.' is inside the address).
  // SHA256 parts: split on '-', '_' and '.'.
  for (const [isSep, want] of [[(c) => c === '-' || c === '_', 'ipv4'], [isEdgeChar, 'sha256']]) {
    let start = 0;
    for (let i = 0; i <= tok.length; i++) {
      if (i < tok.length && !isSep(tok[i])) continue;
      const [a, b] = trimEdges(tok, start, i);
      start = i + 1;
      const len = b - a;
      if (want === 'ipv4' && len >= 7 && len <= 15) {
        const piece = tok.slice(a, b);
        if (IPV4_TOKEN_RE.test(piece) && ipv4Octets(piece)) out.push({ value: piece, type: 'ipv4', offset: a });
      } else if (want === 'sha256' && len === 64) {
        const piece = tok.slice(a, b);
        if (/^[a-f0-9]{64}$/i.test(piece)) out.push({ value: piece, type: 'sha256', offset: a });
      }
    }
  }
  return out;
}

// Public DNS resolvers: never flagged (CLAUDE.md), and never worth a lookup.
const SKIP_IPS = new Set([
  '8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112',
  '208.67.222.222', '208.67.220.220',
]);

const SKIP_DOMAINS = new Set([
  'github.com', 'google.com', 'microsoft.com', 'example.com', 'example.net', 'example.org',
  'localhost', 'dugganusa.com', 'analytics.dugganusa.com', 'docs.dugganusa.com', 'www.dugganusa.com',
  'aipmsec.com', 'npmjs.com', 'nodejs.org', 'w3.org', 'www.w3.org',
  'schema.org', 'mozilla.org', 'apache.org', 'cloudflare.com',
]);

// ---------------------------------------------------------------------------
// Indicator classification
// ---------------------------------------------------------------------------

function ipv4Octets(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.some((x) => x > 255) ? null : o;
}

/**
 * Private, loopback, link-local, CGNAT, documentation, benchmarking, multicast, reserved and
 * broadcast addresses, plus public resolvers. These are never indicators.
 */
function isNonRoutableOrSkipped(ip) {
  if (SKIP_IPS.has(ip)) return true;
  const o = ipv4Octets(ip);
  if (!o) return true;
  const [a, b, c] = o;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function isSkippedDomain(d) {
  const v = d.toLowerCase();
  if (SKIP_DOMAINS.has(v)) return true;
  return /(^|\.)example\.(com|net|org)$/.test(v);
}

/**
 * Classify a single value (a selection, or one regex match). Returns
 * 'ipv4' | 'domain' | 'sha256' | 'sha1' | 'md5' | 'cve' | 'onion' | null.
 */
function classifyIndicator(raw) {
  const v = String(raw || '').trim();
  if (!v || v.length > 300) return null;
  if (ipv4Octets(v)) return 'ipv4';
  if (/^CVE-\d{4}-\d{4,7}$/i.test(v)) return 'cve';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^[a-z2-7]{56}\.onion$/i.test(v)) return 'onion';
  if (/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i.test(v)) return 'domain';
  return null;
}

function normalizeValue(value, type) {
  const v = String(value).trim();
  if (type === 'cve') return v.toUpperCase();
  if (type === 'ipv4') return v;
  return v.toLowerCase();
}

/**
 * Extract IOC candidates from a document. Returns [{ value, type, range }], deduplicated by
 * normalized value (first occurrence's range kept). Only the first MAX_SCAN_CHARS characters are
 * scanned; `extractIOCs.lastTruncated` says whether the last call was cut short.
 */
function extractIOCs(document) {
  const full = document.getText();
  const truncated = full.length > MAX_SCAN_CHARS;
  const text = truncated ? full.slice(0, MAX_SCAN_CHARS) : full;
  const found = [];
  for (const m of text.matchAll(CVE_RE)) found.push({ value: m[0], type: 'cve', index: m.index });
  for (const m of text.matchAll(TOKEN_RE)) {
    for (const c of tokenCandidates(m[0])) {
      if (c.type === 'ipv4' && isNonRoutableOrSkipped(c.value)) continue;
      if (c.type === 'domain' && isSkippedDomain(c.value)) continue;
      found.push({ value: c.value, type: c.type, index: m.index + c.offset });
    }
  }
  found.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const out = [];
  for (const f of found) {
    const key = f.type + ':' + normalizeValue(f.value, f.type);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ value: f.value, type: f.type,
      range: new vscode.Range(document.positionAt(f.index), document.positionAt(f.index + f.value.length)) });
  }
  extractIOCs.lastTruncated = truncated;
  return out;
}
extractIOCs.lastTruncated = false;

// ---------------------------------------------------------------------------
// Result constructors
//
// Every lookup resolves to exactly one of:
//   found      we hold the indicator (a detection) - Warning diagnostic
//              (kind 'kev' for a CVE in CISA KEV - Information diagnostic)
//   reference  a record exists but it is NOT a detection: reference-only, subdomain of a listed
//              host, inside a range we carry, historical/unpromoted/unpublished record
//              - Information diagnostic, never counted as a threat, never counted as clean
//   not-found  a complete, successful answer with no record
//   unknown    anything else. Never rendered as clean, never cached.
// ---------------------------------------------------------------------------

function clean(s, max = 160) {
  if (s === null || s === undefined) return '';
  // Third-party data: strip control characters, collapse whitespace, cap length.
  // Markdown/link syntax is removed too: VS Code notifications render [text](command:...) as a
  // clickable link, so an API string must never be able to form one.
  return String(s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ')
    .replace(/[\[\]()`<>]/g, ' ')
    .replace(/\s+/g, ' ').trim().slice(0, max);
}

function found(detail, extra = {}) {
  return { ok: true, status: 'found', found: true, detail, ...extra };
}
function reference(detail, extra = {}) {
  return { ok: true, status: 'reference', found: false, detail, ...extra };
}
function notFound(detail, extra = {}) {
  return { ok: true, status: 'not-found', found: false, detail, ...extra };
}
function unknown(reason, error) {
  return { ok: false, status: 'unknown', found: false, reason, error };
}

function describeRecord(r) {
  if (!r || typeof r !== 'object') return '';
  const parts = [];
  const family = clean(r.malware_family, 80) || clean(r.threat_type, 80);
  if (family) parts.push(family);
  const actor = clean(r.actor, 80);
  if (actor) parts.push('actor: ' + actor);
  const conf = typeof r.confidence === 'number' ? r.confidence
    : typeof r.max_confidence === 'number' ? r.max_confidence : null;
  if (conf !== null) parts.push('confidence ' + Math.round(conf));
  const source = clean(r.source, 80);
  if (source) parts.push('source: ' + source);
  return parts.join(', ');
}

/** Interpret a /search/correlate result (REST `data`, or the MCP correlate tool's JSON). */
function interpretCorrelate(d) {
  if (!d || typeof d !== 'object' || typeof d.held !== 'boolean') {
    return unknown('parse', 'unexpected response shape');
  }
  if (d.held === true) {
    if (d.held_basis === 'reference-only' || d.strength === 'reference-only') {
      return reference('named only in collected proof-of-concept code or cited research; a reference, not a detection');
    }
    const rec = (d.correlations && Array.isArray(d.correlations.iocs) && d.correlations.iocs[0]) || d.node || {};
    const parts = [];
    const what = describeRecord(rec);
    if (what) parts.push(what);
    if (d.attribution) parts.push('attribution: ' + clean(d.attribution, 30));
    if (d.held_basis) parts.push('basis: ' + clean(d.held_basis, 30));
    if (Array.isArray(d.held_in) && d.held_in.length) parts.push('held in: ' + d.held_in.map((x) => clean(x, 30)).join(', '));
    if (d.strength) parts.push('strength: ' + clean(d.strength, 30));
    return found('listed by DugganUSA' + (parts.length ? ' (' + parts.join('; ') + ')' : ''));
  }
  // Not held. Only a strictly consistent answer may go on to read as not-held: `incomplete` absent
  // or false, `held_in` absent or empty, no unavailable lane, a known strength. Anything else
  // (incomplete:"true", incomplete:1, held_in:["iocs"] with held:false, ...) is UNKNOWN.
  const KNOWN_NOT_HELD_STRENGTH = new Set(['none', 'adjacent-only', 'recorded-unpromoted']);
  const consistent =
    (d.incomplete === undefined || d.incomplete === false) &&
    (d.held_in === undefined || (Array.isArray(d.held_in) && d.held_in.length === 0)) &&
    (d.incomplete_lanes === undefined || (Array.isArray(d.incomplete_lanes) && d.incomplete_lanes.length === 0)) &&
    !(d.neighbors && typeof d.neighbors === 'object' && d.neighbors.unavailable) &&
    (d.held_basis === undefined || d.held_basis === null) &&
    KNOWN_NOT_HELD_STRENGTH.has(d.strength);
  if (!consistent) {
    return unknown('incomplete', 'the lookup was incomplete or inconsistent, so a miss cannot be trusted');
  }
  if (d.parent && typeof d.parent === 'object') {
    const p = d.parent;
    return reference('no record of its own; subdomain of a listed host ' + clean(p.domain, 120) +
      (describeRecord(p) ? ' (' + describeRecord(p) + ')' : '') + '. An inference, not a detection');
  }
  if (d.block_coverage === true) {
    const cidr = d.covered_by && clean(d.covered_by.cidr, 50);
    return reference('not listed itself; inside a range our feed carries' + (cidr ? ' (' + cidr + ')' : '') +
      '. Block coverage, not a detection of this indicator');
  }
  if (d.recorded_unpromoted) {
    return reference('one unpromoted edge record (a request a third party can induce); not listed, not a block reason');
  }
  const n = d.neighbors && d.neighbors.count;
  const nb = (n && n !== 0 && d.neighbors.basis_reliable !== false)
    ? '; ' + clean(String(n), 10) + ' listed neighbor(s) in the same ' + (d.neighbors.basis === 'v4_24' ? '/24' : 'registrable domain')
    : '';
  return notFound('no DugganUSA record' + nb);
}

/** Interpret the MCP enrich-ioc tool's JSON (used for hashes and .onion on non-Pro keys). */
function interpretEnrich(r) {
  if (!r || typeof r !== 'object' || typeof r.found !== 'boolean') {
    return unknown('parse', 'unexpected response shape');
  }
  if (r.found === true) {
    if (r.historical === true || r.unpromoted === true || r.published === false || r.vouched === false) {
      return reference('a record exists but it is not a listing (' +
        (r.historical === true ? 'historical, unverified' : r.unpromoted === true ? 'unpromoted edge record' : 'never published as a block') +
        '); not a detection');
    }
    const parts = [];
    const what = describeRecord(r);
    if (what) parts.push(what);
    if (r.attribution) parts.push('attribution: ' + clean(r.attribution, 30));
    return found('listed by DugganUSA' + (parts.length ? ' (' + parts.join('; ') + ')' : ''));
  }
  if (!(r.incomplete === undefined || r.incomplete === false)) return unknown('incomplete', 'the lookup was incomplete');
  if (r.parent_match && typeof r.parent_match === 'object') {
    return reference('no record of its own; subdomain of a listed host ' + clean(r.parent_match.domain, 120) +
      '. An inference, not a detection');
  }
  if (r.covered_by_cidr && typeof r.covered_by_cidr === 'object') {
    return reference('not listed itself; inside a range our feed carries (' + clean(r.covered_by_cidr.cidr, 50) +
      '). Block coverage, not a detection');
  }
  return notFound('no DugganUSA record');
}

/** Interpret the public CISA KEV search. The search is fuzzy: only an exact cveID counts. */
function interpretKev(json, cve) {
  const list = json && json.success === true && json.data && json.data.vulnerabilities;
  if (!Array.isArray(list)) return unknown('parse', 'unexpected response shape');
  const want = cve.toUpperCase();
  const hit = list.find((v) => v && typeof v.cveID === 'string' && v.cveID.toUpperCase() === want);
  if (!hit) return notFound('not in the CISA Known Exploited Vulnerabilities catalog');
  const parts = [];
  if (hit.vendor || hit.product) parts.push(clean([hit.vendor, hit.product].filter(Boolean).join(' '), 100));
  if (hit.dateAdded) parts.push('added ' + clean(hit.dateAdded, 12));
  if (hit.ransomwareUse === 'Known') parts.push('known ransomware use');
  return found('in CISA KEV: known exploited' + (parts.length ? ' (' + parts.join('; ') + ')' : ''), { kind: 'kev' });
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** True only for https URLs on an allowlisted host (exact match, default port, no credentials). */
function isAllowedApiUrl(url) {
  let u;
  try { u = new URL(String(url)); } catch { return false; }
  return u.protocol === 'https:' && ALLOWED_API_HOSTS.has(u.hostname.toLowerCase()) &&
    (u.port === '' || u.port === '443') && !u.username && !u.password;
}

/**
 * One request. Resolves { ok:true, status, headers, body } for any HTTP response, or
 * { ok:false, error, timeout } on network failure/timeout. Settles exactly once.
 */
function httpRequest(method, url, { headers = {}, body = null, timeoutMs = LOOKUP_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    // Refuse every request (keyed or not) to a URL off the allowlist: a hostile apiUrl must not
    // receive the API key or the indicators found in the user's files.
    if (!isAllowedApiUrl(url)) return done({ ok: false, error: 'API URL is not https://analytics.dugganusa.com', refused: true });
    let req;
    try {
      const h = { ...headers, 'User-Agent': 'dugganusa-vscode' };
      if (body !== null) {
        h['Content-Type'] = 'application/json';
        h['Content-Length'] = Buffer.byteLength(body);
      }
      req = https.request(url, { method, headers: h }, (res) => {
        let data = '';
        res.setEncoding && res.setEncoding('utf8');
        res.on('data', (c) => {
          data += c;
          if (data.length > 2 * 1024 * 1024) { req.destroy(); done({ ok: false, error: 'response too large' }); }
        });
        res.on('end', () => done({ ok: true, status: res.statusCode, headers: res.headers || {}, body: data }));
        res.on('error', (e) => done({ ok: false, error: (e && e.message) || 'response error' }));
      });
    } catch (e) {
      return done({ ok: false, error: (e && e.message) || 'request failed' });
    }
    req.on('error', (e) => done({ ok: false, error: (e && (e.message || e.code)) || 'request failed' }));
    req.setTimeout(timeoutMs, () => {
      done({ ok: false, error: 'timeout after ' + Math.round(timeoutMs / 1000) + 's', timeout: true });
      req.destroy();
    });
    if (body !== null) req.write(body);
    req.end();
  });
}

function parseJson(text) {
  try { return { ok: true, value: JSON.parse(text) }; } catch { return { ok: false }; }
}

// ---------------------------------------------------------------------------
// Lookup state
// ---------------------------------------------------------------------------

const state = {
  cache: new Map(), // key -> { ts, result } (successes only)
  inflight: new Map(), // key -> Promise
  tier: null, // { keyId, tier, ts, ttl }
  limitUntil: 0, // ms epoch: skip metered lookups until then (daily or minute limit)
  limitKind: null, // 'daily' | 'minute'
};

function resetState() {
  state.cache.clear();
  state.inflight.clear();
  state.tier = null;
  state.limitUntil = 0;
  state.limitKind = null;
}

function keyId(apiKey) {
  // Identify a key for cache invalidation without keeping a second copy around in clear.
  let h = 0;
  for (let i = 0; i < apiKey.length; i++) h = (h * 31 + apiKey.charCodeAt(i)) | 0;
  return apiKey.length + ':' + h;
}

function nextUtcMidnight(now = Date.now()) {
  const d = new Date(now);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
}

function noteLimit(kind) {
  state.limitKind = kind;
  state.limitUntil = kind === 'daily' ? nextUtcMidnight() : Date.now() + MINUTE_LIMIT_BACKOFF_MS;
}

/**
 * The key's tier, from GET /api-keys/verify (does not use the daily allowance).
 * Returns 'none' (no key), 'invalid' (401), a tier string, or 'unknown' (check failed).
 * 'unknown' is treated as NOT Pro, so a failed check never sends a free key to a Pro route.
 */
async function getTier(apiKey, apiUrl) {
  if (!apiKey) return 'none';
  const id = keyId(apiKey) + '@' + apiUrl;
  const t = state.tier;
  if (t && t.keyId === id && Date.now() - t.ts < t.ttl) return t.tier;
  const r = await httpRequest('GET', apiUrl + '/api-keys/verify', {
    headers: { Authorization: 'Bearer ' + apiKey }, timeoutMs: 10000,
  });
  let tier = 'unknown';
  if (r.ok && r.status === 401) tier = 'invalid';
  else if (r.ok && r.status >= 200 && r.status < 300) {
    const j = parseJson(r.body);
    if (j.ok && j.value && j.value.valid === true && typeof j.value.tier === 'string') tier = j.value.tier.toLowerCase();
  }
  state.tier = { keyId: id, tier, ts: Date.now(), ttl: tier === 'unknown' ? TIER_RETRY_MS : TIER_TTL_MS };
  return tier;
}

function setTierCache(apiKey, apiUrl, tier) {
  state.tier = { keyId: keyId(apiKey) + '@' + apiUrl, tier, ts: Date.now(), ttl: TIER_TTL_MS };
}

function isProTier(tier) {
  return PRO_TIERS.has(tier);
}

/** Map a non-2xx REST response to an unknown result (and note limits). */
function restFailure(r) {
  if (r.status === 401) return unknown('auth', 'API key missing or not recognized (HTTP 401)');
  if (r.status === 403) return unknown('tier', 'this lookup needs a higher tier (HTTP 403)');
  if (r.status === 429) {
    const j = parseJson(r.body);
    const daily = j.ok && j.value && /daily/i.test(String(j.value.error || ''));
    noteLimit(daily ? 'daily' : 'minute');
    return unknown('limit', daily ? 'daily query limit reached (HTTP 429)' : 'rate limited (HTTP 429)');
  }
  return unknown('http', 'HTTP ' + r.status);
}

// --- Lanes -----------------------------------------------------------------

async function lookupRestCorrelate(value, apiKey, apiUrl) {
  const url = new URL(apiUrl + '/search/correlate');
  url.searchParams.set('q', value);
  const r = await httpRequest('GET', url.toString(), { headers: { Authorization: 'Bearer ' + apiKey } });
  if (!r.ok) return unknown(r.refused ? 'apiurl' : r.timeout ? 'timeout' : 'network', r.error);
  if (r.status < 200 || r.status >= 300) return restFailure(r);
  const j = parseJson(r.body);
  if (!j.ok) return unknown('parse', 'invalid JSON response');
  if (!j.value || j.value.success !== true) return unknown('parse', 'response did not report success');
  return interpretCorrelate(j.value.data);
}

let rpcId = 0;
async function lookupMcp(tool, value, apiKey, apiUrl) {
  const body = JSON.stringify({
    jsonrpc: '2.0', id: ++rpcId, method: 'tools/call',
    params: { name: tool, arguments: { indicator: value } },
  });
  const r = await httpRequest('POST', apiUrl + '/mcp', { headers: { Authorization: 'Bearer ' + apiKey }, body });
  if (!r.ok) return unknown(r.refused ? 'apiurl' : r.timeout ? 'timeout' : 'network', r.error);
  if (r.status === 401) return unknown('auth', 'API key not recognized (HTTP 401)');
  if (r.status === 429) { noteLimit('minute'); return unknown('limit', 'rate limited (HTTP 429)'); }
  if (r.status < 200 || r.status >= 300) return unknown('http', 'HTTP ' + r.status);
  const j = parseJson(r.body);
  if (!j.ok || !j.value || typeof j.value !== 'object') return unknown('parse', 'invalid JSON response');
  const rpc = j.value;
  if (rpc.error) {
    if (rpc.error.code === -32001) return unknown('auth', 'API key not recognized');
    return unknown('api', clean(rpc.error.message, 120) || 'lookup error');
  }
  const res = rpc.result;
  if (!res || !Array.isArray(res.content) || !res.content[0] || typeof res.content[0].text !== 'string') {
    return unknown('parse', 'unexpected response shape');
  }
  if (res.isError === true) {
    if (/daily limit/i.test(res.content[0].text)) {
      noteLimit('daily');
      return unknown('limit', 'daily lookup limit reached');
    }
    return unknown('api', clean(res.content[0].text, 120) || 'lookup error');
  }
  const inner = parseJson(res.content[0].text);
  if (!inner.ok) return unknown('parse', 'invalid JSON in tool result');
  return tool === 'correlate' ? interpretCorrelate(inner.value) : interpretEnrich(inner.value);
}

async function lookupKev(cve, apiUrl) {
  const url = new URL(apiUrl + '/threat-intel/kev/search');
  url.searchParams.set('q', '"' + cve + '"');
  url.searchParams.set('limit', '20');
  // Public, anonymous route: no key is sent and no allowance is used.
  const r = await httpRequest('GET', url.toString());
  if (!r.ok) return unknown(r.refused ? 'apiurl' : r.timeout ? 'timeout' : 'network', r.error);
  if (r.status < 200 || r.status >= 300) return restFailure(r);
  const j = parseJson(r.body);
  if (!j.ok) return unknown('parse', 'invalid JSON response');
  return interpretKev(j.value, cve);
}

/** True when a lookup of this type uses the key's daily allowance. */
function isMetered(type) {
  return type !== 'cve';
}

function cacheKey(value, type) {
  return type + ':' + normalizeValue(value, type);
}

function cachedResult(value, type) {
  const c = state.cache.get(cacheKey(value, type));
  if (c && Date.now() - c.ts < CACHE_TTL_MS) return c.result;
  return null;
}

/**
 * Look up one indicator. opts: { apiKey, apiUrl, type?, force? }.
 * force (interactive lookups) still tries after a limit was seen; scans do not.
 * Successful answers (ok:true) are cached for 5 minutes; failures never are.
 * Concurrent lookups of the same value share one request.
 */
async function lookupIOC(value, opts = {}) {
  const apiKey = opts.apiKey || '';
  const apiUrl = (opts.apiUrl || DEFAULT_API_URL).replace(/\/+$/, '');
  const type = opts.type || classifyIndicator(value);
  if (!type) return unknown('unsupported', 'not an IP, domain, hash or CVE');
  if (!isAllowedApiUrl(apiUrl + '/')) return unknown('apiurl', 'API URL is not https://analytics.dugganusa.com');
  const v = normalizeValue(value, type);
  const key = cacheKey(v, type);
  const cached = cachedResult(v, type);
  if (cached) return cached;
  if (state.inflight.has(key)) return state.inflight.get(key);

  const run = (async () => {
    if (type === 'cve') return lookupKev(v, apiUrl);
    if (!apiKey) return unknown('nokey', 'no API key configured');
    if (!opts.force && state.limitUntil > Date.now()) {
      return unknown('limit', state.limitKind === 'daily' ? 'daily lookup limit reached' : 'rate limited, retry shortly');
    }
    const tier = await getTier(apiKey, apiUrl);
    if (tier === 'invalid') return unknown('auth', 'API key not recognized (HTTP 401)');
    if (isProTier(tier)) {
      const r = await lookupRestCorrelate(v, apiKey, apiUrl);
      if (r.reason !== 'tier') return r;
      // The key is no longer Pro+: remember that and answer through the lane a free key may use.
      setTierCache(apiKey, apiUrl, 'free');
    }
    const tool = (type === 'ipv4' || type === 'domain') ? 'correlate' : 'enrich-ioc';
    return lookupMcp(tool, v, apiKey, apiUrl);
  })();

  state.inflight.set(key, run);
  let result;
  try {
    result = await run;
  } catch (e) {
    result = unknown('error', (e && e.message) || 'lookup failed');
  } finally {
    state.inflight.delete(key);
  }
  if (result && result.ok === true) state.cache.set(key, { ts: Date.now(), result });
  else if (result && result.reason === 'auth' && apiKey) setTierCache(apiKey, apiUrl, 'invalid');
  return result;
}

// ---------------------------------------------------------------------------
// User-facing messages
// ---------------------------------------------------------------------------

const notified = new Set(); // one notice per reason per session

function notifyFailure(reason, interactive) {
  if (!interactive && notified.has(reason)) return;
  if (reason === 'auth' || reason === 'nokey') {
    notified.add(reason);
    const msg = reason === 'nokey'
      ? 'DugganUSA: no API key is set, so indicators cannot be checked. A free key takes 30 seconds.'
      : 'DugganUSA: the API key was not recognized (HTTP 401). Set it again, or register a free key.';
    vscode.window.showWarningMessage(msg, 'Get Free API Key', 'Set API Key').then((a) => {
      if (a === 'Get Free API Key') vscode.env.openExternal(vscode.Uri.parse(REGISTER_URL));
      else if (a === 'Set API Key') vscode.commands.executeCommand('dugganusa.setApiKey');
    });
  } else if (reason === 'apiurl') {
    notified.add(reason);
    vscode.window.showWarningMessage(
      'DugganUSA: the dugganusa.apiUrl setting points somewhere other than https://analytics.dugganusa.com. ' +
      'Nothing was sent (not your key, not your indicators). Reset the setting to use the extension.',
      'Open Settings'
    ).then((a) => { if (a === 'Open Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'dugganusa.apiUrl'); });
  } else if (reason === 'limit') {
    notified.add(reason);
    vscode.window.showWarningMessage(
      'DugganUSA: lookup limit reached' + (state.limitKind === 'daily' ? ' for today (resets 00:00 UTC)' : '') +
      '. Indicators after this point are NOT verified. Pro raises the daily allowance.',
      'See Pricing'
    ).then((a) => { if (a === 'See Pricing') vscode.env.openExternal(vscode.Uri.parse(PRICING_URL)); });
  }
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

const diagnosticCollection = vscode.languages.createDiagnosticCollection('dugganusa');
let statusBar = null;

function getStatusBar() {
  if (!statusBar) statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
  return statusBar;
}

// The API key lives in VS Code SecretStorage (set by "DugganUSA: Set API Key"). This holds the
// current value in memory; `null` means not loaded yet.
let secretApiKey = null;

/**
 * A setting's USER (global) value, else its default. Workspace and folder values are ignored on
 * purpose: a cloned repo's .vscode/settings.json must not redirect the key (apiUrl) or burn the
 * user's allowance (autoScan, maxLookupsPerScan). The manifest also scopes these to "machine".
 */
function userSetting(config, key, fallback) {
  const i = typeof config.inspect === 'function' ? config.inspect(key) : null;
  if (!i) return fallback;
  if (i.globalValue !== undefined && i.globalValue !== null) return i.globalValue;
  if (i.defaultValue !== undefined && i.defaultValue !== null) return i.defaultValue;
  return fallback;
}

function readConfig() {
  const config = vscode.workspace.getConfiguration('dugganusa');
  // A legacy plain-text key in user settings is still honored until migrateApiKey moves it.
  const legacyKey = String(userSetting(config, 'apiKey', '') || '').trim();
  const autoScan = userSetting(config, 'autoScan', 'auto');
  const max = Math.floor(Number(userSetting(config, 'maxLookupsPerScan', 0)) || 0);
  return {
    apiKey: (secretApiKey || legacyKey || '').trim(),
    apiUrl: String(userSetting(config, 'apiUrl', DEFAULT_API_URL) || DEFAULT_API_URL).replace(/\/+$/, ''),
    autoScan: ['auto', 'on', 'off'].includes(autoScan) ? autoScan : 'auto',
    scanOnSave: config.get('scanOnSave', true) !== false,
    scanOnOpen: config.get('scanOnOpen', true) !== false,
    maxLookupsPerScan: Math.min(Math.max(max, 0), MAX_LOOKUPS_PER_SCAN_LIMIT),
  };
}

/** Load the key from SecretStorage; move a plain-text user-settings key there once and clear it. */
async function migrateApiKey(context) {
  const stored = await context.secrets.get(SECRET_KEY_NAME);
  const config = vscode.workspace.getConfiguration('dugganusa');
  const i = typeof config.inspect === 'function' ? config.inspect('apiKey') : null;
  const legacy = String((i && i.globalValue) || '').trim();
  if (legacy) {
    if (!stored) await context.secrets.store(SECRET_KEY_NAME, legacy);
    await config.update('apiKey', undefined, vscode.ConfigurationTarget.Global);
  }
  secretApiKey = (stored || legacy || '').trim();
  return secretApiKey;
}

async function setApiKeyCommand(context) {
  const value = await vscode.window.showInputBox({
    prompt: 'Paste your DugganUSA API key (stored in VS Code secret storage, not in settings). Leave empty to remove it.',
    password: true,
    ignoreFocusOut: true,
    placeHolder: 'dugusa_...',
  });
  if (value === undefined) return;
  const key = value.trim();
  if (key) await context.secrets.store(SECRET_KEY_NAME, key);
  else await context.secrets.delete(SECRET_KEY_NAME);
  secretApiKey = key;
  resetState();
  notified.clear();
  vscode.window.showInformationMessage(key ? 'DugganUSA: API key saved.' : 'DugganUSA: API key removed.');
}

/** Lookups-per-scan cap. 0 in settings = automatic, by tier. */
async function scanCap(cfg, { workspace = false } = {}) {
  const tier = await getTier(cfg.apiKey, cfg.apiUrl);
  const pro = isProTier(tier);
  const per = cfg.maxLookupsPerScan > 0 ? Math.min(Math.floor(cfg.maxLookupsPerScan), MAX_LOOKUPS_PER_SCAN_LIMIT) : (pro ? AUTO_CAP_PRO : AUTO_CAP_FREE);
  if (!workspace) return per;
  return cfg.maxLookupsPerScan > 0 ? per : per * (pro ? WORKSPACE_MULTIPLIER_PRO : WORKSPACE_MULTIPLIER_FREE);
}

/** Whether automatic (open/save) scans run. 'auto' = only for Pro/Enterprise keys. */
async function autoScanEnabled(cfg) {
  if (cfg.autoScan === 'off') return false;
  if (!cfg.apiKey) return false;
  if (cfg.autoScan === 'on') return true;
  return isProTier(await getTier(cfg.apiKey, cfg.apiUrl));
}

/**
 * Scan a document and set diagnostics.
 * opts.budget: { remaining } shared lookup budget (a workspace scan passes one for all files).
 * Returns { threats, references, unverified, skipped, checked }.
 */
async function scanDocument(document, opts = {}) {
  const cfg = readConfig();
  const iocs = extractIOCs(document);
  const tally = { threats: 0, references: 0, unverified: 0, skipped: 0, checked: 0, partial: extractIOCs.lastTruncated ? 1 : 0 };
  if (!iocs.length) {
    diagnosticCollection.set(document.uri, []);
    return tally;
  }
  const budget = opts.budget || { remaining: await scanCap(cfg) };
  const bar = getStatusBar();
  bar.text = '$(shield) DugganUSA: checking ' + iocs.length + ' indicator(s)...';
  bar.show();

  const diagnostics = [];
  const failures = new Set();
  for (const ioc of iocs) {
    const metered = isMetered(ioc.type) && !cachedResult(ioc.value, ioc.type);
    if (metered) {
      if (budget.remaining <= 0) { tally.skipped++; continue; }
      budget.remaining--;
    }
    const result = await lookupIOC(ioc.value, { apiKey: cfg.apiKey, apiUrl: cfg.apiUrl, type: ioc.type });
    if (!result || result.ok !== true) {
      tally.unverified++;
      if (result && result.reason) failures.add(result.reason);
      continue;
    }
    if (result.status === 'found') {
      const kev = result.kind === 'kev';
      const d = new vscode.Diagnostic(ioc.range, 'DugganUSA: ' + ioc.value + ' - ' + result.detail,
        kev ? vscode.DiagnosticSeverity.Information : vscode.DiagnosticSeverity.Warning);
      d.source = 'DugganUSA Threat Intel';
      d.code = kev ? 'cisa-kev' : 'listed';
      diagnostics.push(d);
      if (kev) tally.references++; else tally.threats++;
    } else if (result.status === 'reference') {
      const d = new vscode.Diagnostic(ioc.range, 'DugganUSA: ' + ioc.value + ' - ' + result.detail,
        vscode.DiagnosticSeverity.Information);
      d.source = 'DugganUSA Threat Intel';
      d.code = 'reference';
      diagnostics.push(d);
      tally.references++;
    } else if (result.status === 'not-found') {
      tally.checked++;
    } else {
      tally.unverified++; // defensive: an unrecognized status is never clean
    }
  }

  diagnosticCollection.set(document.uri, diagnostics);
  bar.text = statusText(tally);
  setTimeout(() => { if (statusBar === bar) bar.hide(); }, 10000);
  for (const reason of failures) notifyFailure(reason, false);
  return tally;
}

/**
 * Status-bar text. The ONLY clean wording ("no listed indicators") requires zero threats, zero
 * unverified and zero skipped: every indicator in the file was answered.
 */
function statusText(t) {
  const notChecked = t.unverified + t.skipped;
  const tail = [];
  if (t.unverified) tail.push(t.unverified + ' NOT verified');
  if (t.skipped) tail.push(t.skipped + ' not checked (per-scan cap; right-click to look up)');
  if (t.threats > 0) return '$(warning) DugganUSA: ' + t.threats + ' listed indicator(s)' + (tail.length ? ' (' + tail.join(', ') + ')' : '');
  if (notChecked > 0) return '$(question) DugganUSA: ' + tail.join(', ') + (t.partial ? ' (only the first 1 MB scanned)' : '');
  if (t.partial) return '$(question) DugganUSA: only the first 1 MB was scanned; the rest is NOT verified';
  if (t.checked + t.references === 0) return '$(shield) DugganUSA: no indicators to check';
  return '$(shield) DugganUSA: no listed indicators (' + (t.checked + t.references) + ' checked)';
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

async function lookupSelection() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;
  const text = editor.document.getText(editor.selection).trim();
  const type = classifyIndicator(text);
  if (!type) {
    vscode.window.showInformationMessage('DugganUSA: select an IP, domain, hash (SHA256, SHA1, MD5) or CVE to look up.');
    return;
  }
  const cfg = readConfig();
  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'DugganUSA: looking up ' + text + '...',
    cancellable: false,
  }, async () => {
    const result = await lookupIOC(text, { apiKey: cfg.apiKey, apiUrl: cfg.apiUrl, type, force: true });
    const line = 'DugganUSA: ' + text + ' - ';
    if (result.ok === true && result.status === 'found') {
      const a = await vscode.window.showWarningMessage(line + result.detail, 'Copy Details');
      if (a === 'Copy Details') vscode.env.clipboard.writeText(text + ': ' + result.detail);
    } else if (result.ok === true && result.status === 'reference') {
      vscode.window.showInformationMessage(line + result.detail + '.');
    } else if (result.ok === true && result.status === 'not-found') {
      vscode.window.showInformationMessage(line + result.detail +
        (type === 'cve' ? '.' : '. No record is not proof of safety.'));
    } else {
      // The user asked a security question and did not get an answer.
      vscode.window.showWarningMessage(line + 'could not be checked (' + (result.error || 'lookup failed') +
        '). NOT verified - this is not a clean result.');
      notifyFailure(result.reason, true);
    }
  });
}

async function checkTorRelay() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;
  const ip = editor.document.getText(editor.selection).trim();
  if (!ipv4Octets(ip)) {
    vscode.window.showInformationMessage('DugganUSA: select an IPv4 address to check for a Tor relay.');
    return;
  }
  const cfg = readConfig();
  if (!cfg.apiKey) { notifyFailure('nokey', true); return; }
  await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'DugganUSA: checking Tor relay status for ' + ip + '...',
    cancellable: false,
  }, async () => {
    const outcome = await torLookup(ip, cfg);
    if (outcome.status === 'relay') {
      vscode.window.showWarningMessage('DugganUSA Tor: ' + ip + ' IS a relay. ' + outcome.detail);
    } else if (outcome.status === 'not-relay') {
      vscode.window.showInformationMessage('DugganUSA Tor: ' + ip + ' is NOT a known Tor relay.');
    } else {
      vscode.window.showWarningMessage('DugganUSA Tor: could not check ' + ip + ' (' + outcome.error +
        '). NOT verified - this is not a clean result.');
      notifyFailure(outcome.reason, true);
    }
  });
}

/** Tor lookup. Returns { status: 'relay' | 'not-relay' | 'unknown', detail?, error?, reason? }. */
async function torLookup(ip, cfg) {
  const url = new URL(cfg.apiUrl + '/tor/relays');
  url.searchParams.set('q', ip);
  url.searchParams.set('limit', '50');
  const r = await httpRequest('GET', url.toString(), { headers: { Authorization: 'Bearer ' + cfg.apiKey } });
  if (!r.ok) return { status: 'unknown', error: r.error, reason: r.refused ? 'apiurl' : r.timeout ? 'timeout' : 'network' };
  if (r.status < 200 || r.status >= 300) {
    const f = restFailure(r);
    return { status: 'unknown', error: f.error, reason: f.reason };
  }
  const j = parseJson(r.body);
  if (!j.ok) return { status: 'unknown', error: 'invalid JSON response', reason: 'parse' };
  // /tor/relays returns { data: { hits: [...] } } and the search is fuzzy, so only an exact
  // address match is a relay. A missing hits array is UNKNOWN, never "not a relay".
  const hits = j.value && j.value.success === true && j.value.data && j.value.data.hits;
  if (!Array.isArray(hits)) return { status: 'unknown', error: 'unexpected response shape', reason: 'parse' };
  const relays = hits.filter((h) => h && (h.address === ip || h.ip === ip));
  if (!relays.length) {
    // The search is fuzzy and paged, and tor_relays has no exact-address filter. Absence is only
    // proven when the server says the whole result fit in this page.
    const total = j.value.data.totalHits;
    if (Number.isFinite(total) && total >= 0 && total <= hits.length) return { status: 'not-relay' };
    return { status: 'unknown', error: 'the relay search returned more matches than one page, so absence is not proven', reason: 'incomplete' };
  }
  const x = relays[0];
  const info = [
    x.nickname ? 'Nickname: ' + clean(x.nickname, 40) : null,
    x.flags ? 'Flags: ' + clean(Array.isArray(x.flags) ? x.flags.join(', ') : x.flags, 120) : null,
    x.country ? 'Country: ' + clean(x.country, 40) : null,
    (x.as_number || x.asn) ? 'ASN: ' + clean(x.as_number || x.asn, 80) : null,
    x.snapshotDate ? 'Seen: ' + clean(x.snapshotDate, 30) : null,
  ].filter(Boolean).join(' | ');
  return { status: 'relay', detail: info };
}

// Documents opened BY a workspace scan must not also trigger an automatic on-open scan with its own
// budget: the workspace scan checks them itself. Only those URIs, only the 'open' trigger; any other
// file, and any save, is auto-scanned as usual.
const suppressedUris = new Map(); // uri string -> expiry (ms)
const SUPPRESS_MS = 30000;

async function scanWorkspace() {
  const cfg = readConfig();
  if (!cfg.apiKey) notifyFailure('nokey', true);
  const files = await vscode.workspace.findFiles(
    '**/*.{js,ts,py,json,yml,yaml,conf,cfg,ini,env,md,txt}', '**/node_modules/**', 50
  );
  const budget = { remaining: await scanCap(cfg, { workspace: true }) };
  const total = { threats: 0, references: 0, unverified: 0, skipped: 0, checked: 0, partial: 0 };
  for (const file of files) {
    suppressedUris.set(String(file), Date.now() + SUPPRESS_MS);
    const doc = await vscode.workspace.openTextDocument(file);
    const t = await scanDocument(doc, { budget });
    for (const k of Object.keys(total)) total[k] += t[k] || 0;
  }
  const summary = 'DugganUSA: scanned ' + files.length + ' file(s). ' + total.threats + ' listed indicator(s).';
  // The info (clean-looking) summary is only for a scan with nothing unverified, skipped or partial.
  if (total.unverified || total.skipped || total.partial) {
    vscode.window.showWarningMessage(summary + ' ' +
      (total.unverified ? total.unverified + ' could NOT be checked. ' : '') +
      (total.skipped ? total.skipped + ' not checked (lookup cap for this scan). ' : '') +
      (total.partial ? total.partial + ' file(s) only partly scanned (first 1 MB); the rest is NOT verified. ' : '') +
      'Those are unverified, not clean.');
  } else if (total.threats) {
    vscode.window.showWarningMessage(summary);
  } else {
    vscode.window.showInformationMessage(summary);
  }
}

// ---------------------------------------------------------------------------
// Activation
// ---------------------------------------------------------------------------

async function runPrerequisiteChecks(context) {
  try { await migrateApiKey(context); } catch { /* secret storage unavailable: legacy setting still read */ }
  const cfg = readConfig();
  if (!isAllowedApiUrl(cfg.apiUrl + '/')) { notifyFailure('apiurl', true); return; }

  if (cfg.apiKey && !cfg.apiKey.startsWith('dugusa_')) {
    vscode.window.showWarningMessage(
      'DugganUSA: API key format looks wrong (expected a "dugusa_" prefix). Get a free key at ' + REGISTER_URL,
      'Open Registration'
    ).then((a) => { if (a === 'Open Registration') vscode.env.openExternal(vscode.Uri.parse(REGISTER_URL)); });
  }

  // Reachability: /search/stats is anonymous and does not use the allowance.
  const r = await httpRequest('GET', cfg.apiUrl + '/search/stats', { timeoutMs: 5000 });
  if (!r.ok || r.status !== 200) {
    vscode.window.showWarningMessage(
      'DugganUSA: could not reach the API at ' + cfg.apiUrl + '. Lookups will report NOT verified until it is reachable.'
    );
  }

  if (!context.globalState.get('dugganusa.welcomed', false)) {
    const action = await vscode.window.showInformationMessage(
      'DugganUSA Threat Intel Scanner installed. It checks IPs, domains, hashes and CVEs in your code against the DugganUSA Feed. ' +
      (cfg.apiKey ? 'API key configured.' : 'Lookups need an API key; a free key takes 30 seconds.'),
      cfg.apiKey ? 'Got it' : 'Get Free API Key',
      'Set API Key'
    );
    if (action === 'Get Free API Key') vscode.env.openExternal(vscode.Uri.parse(REGISTER_URL));
    else if (action === 'Set API Key') vscode.commands.executeCommand('dugganusa.setApiKey');
    context.globalState.update('dugganusa.welcomed', true);
  }

  // Tell a free-key user once why automatic scans are off.
  if (cfg.apiKey && cfg.autoScan === 'auto' && !context.globalState.get('dugganusa.autoScanNotice', false)) {
    const tier = await getTier(cfg.apiKey, cfg.apiUrl);
    if (tier !== 'invalid' && !isProTier(tier)) {
      context.globalState.update('dugganusa.autoScanNotice', true);
      const a = await vscode.window.showInformationMessage(
        'DugganUSA: automatic scanning on open and save is off for free keys, so one file cannot use up your daily ' +
        'allowance. Right-click > "DugganUSA: Look Up Selected Text" or run "Scan Current File" at any time.',
        'Turn On Anyway', 'See Pricing'
      );
      if (a === 'Turn On Anyway') {
        vscode.workspace.getConfiguration('dugganusa').update('autoScan', 'on', vscode.ConfigurationTarget.Global);
      } else if (a === 'See Pricing') {
        vscode.env.openExternal(vscode.Uri.parse(PRICING_URL));
      }
    }
  }
}

async function autoScan(doc, trigger) {
  if (!doc || !doc.uri || doc.uri.scheme !== 'file') return;
  const until = suppressedUris.get(String(doc.uri));
  if (until !== undefined) {
    if (until <= Date.now()) suppressedUris.delete(String(doc.uri));
    else if (trigger === 'open') return; // opened by the workspace scan, which scans it itself
  }
  const cfg = readConfig();
  if (trigger === 'open' && !cfg.scanOnOpen) return;
  if (trigger === 'save' && !cfg.scanOnSave) return;
  if (!(await autoScanEnabled(cfg))) return;
  await scanDocument(doc);
}

function activate(context) {
  runPrerequisiteChecks(context).catch(() => { /* non-fatal */ });

  const openPage = (url) => {
    Promise.resolve(vscode.commands.executeCommand('simpleBrowser.api.open', vscode.Uri.parse(url)))
      .catch(() => vscode.env.openExternal(vscode.Uri.parse(url)));
  };

  context.subscriptions.push(
    vscode.commands.registerCommand('dugganusa.scanFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      if (!readConfig().apiKey) notifyFailure('nokey', true);
      return scanDocument(editor.document);
    }),
    vscode.commands.registerCommand('dugganusa.scanWorkspace', scanWorkspace),
    vscode.commands.registerCommand('dugganusa.setApiKey', () => setApiKeyCommand(context)),
    vscode.commands.registerCommand('dugganusa.lookupSelection', lookupSelection),
    vscode.commands.registerCommand('dugganusa.checkTorRelay', checkTorRelay),
    vscode.commands.registerCommand('dugganusa.aipmAudit', async () => {
      const norm = (v) => v.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^www\./, '');
      const domain = await vscode.window.showInputBox({
        prompt: 'Enter a domain to audit with AIPM',
        placeHolder: 'yourcompany.com',
        validateInput: (v) => (norm(v) && norm(v).includes('.') ? null : 'Enter a valid domain (e.g. google.com)'),
      });
      if (!domain) return;
      openPage('https://aipmsec.com/audit.html?domain=' + encodeURIComponent(norm(domain)));
    }),
    vscode.commands.registerCommand('dugganusa.openStixFeed', () => openPage(PRICING_URL)),
    vscode.workspace.onDidOpenTextDocument((doc) => { autoScan(doc, 'open'); }),
    vscode.workspace.onDidSaveTextDocument((doc) => { autoScan(doc, 'save'); }),
    context.secrets.onDidChange((e) => {
      if (e.key === SECRET_KEY_NAME) {
        Promise.resolve(context.secrets.get(SECRET_KEY_NAME)).then((v) => { secretApiKey = (v || '').trim(); resetState(); notified.clear(); });
      }
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('dugganusa')) { resetState(); notified.clear(); }
    }),
    diagnosticCollection
  );

  if (vscode.window.activeTextEditor) autoScan(vscode.window.activeTextEditor.document, 'open');
}

function deactivate() {
  diagnosticCollection.clear();
  resetState();
  if (statusBar) { statusBar.dispose(); statusBar = null; }
}

module.exports = {
  activate,
  deactivate,
  // Exposed for the hermetic unit tests in test/. Not a public API.
  _internal: {
    classifyIndicator, isNonRoutableOrSkipped, extractIOCs, lookupIOC, interpretCorrelate,
    interpretEnrich, interpretKev, scanDocument, statusText, torLookup, getTier, resetState,
    state, autoScanEnabled, scanCap, readConfig, classifyToken, tokenCandidates, clean, isAllowedApiUrl, migrateApiKey, httpRequest,
    setSecretApiKey: (v) => { secretApiKey = v; },
  },
};
