const test = require('node:test');
const assert = require('node:assert');
const { I, reset, setRoutes, calls, messages, diagnostics, verify, mcpText, rest, doc } = require('./harness');

const API = 'https://analytics.dugganusa.com/api/v1';
const opts = (extra = {}) => ({ apiKey: 'dugusa_testkey', apiUrl: API, ...extra });

const HELD = { held: true, held_in: ['iocs', 'blocked'], held_basis: 'observed', strength: 'multi-lane', attribution: 'first-party',
  correlations: { iocs: [{ malware_family: 'config_probe', confidence: 95, source: 'edge-honeypot' }] } };
const NOT_HELD = { held: false, held_in: [], strength: 'none', incomplete: false, block_coverage: false, neighbors: { count: 0 } };

function freeMcp(toolResult) {
  return (m, u) => {
    if (u.includes('/api-keys/verify')) return verify('free');
    if (u.endsWith('/mcp') && m === 'POST') return toolResult;
    throw new Error('unexpected call ' + m + ' ' + u);
  };
}
function proRest(correlate) {
  return (m, u) => {
    if (u.includes('/api-keys/verify')) return verify('pro');
    if (u.includes('/search/correlate')) return correlate;
    throw new Error('unexpected call ' + m + ' ' + u);
  };
}
function assertUnknown(r, reason) {
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.status, 'unknown');
  assert.strictEqual(r.found, false);
  if (reason) assert.strictEqual(r.reason, reason);
}

// --- Lane selection --------------------------------------------------------

test('free key: IP goes to MCP correlate, never REST correlate', async () => {
  reset(); setRoutes(freeMcp(mcpText(HELD)));
  const r = await I.lookupIOC('101.36.104.239', opts());
  assert.strictEqual(r.status, 'found');
  assert.ok(!calls.some((c) => c.url.includes('/search/correlate')));
  const mcp = calls.find((c) => c.url.endsWith('/mcp'));
  assert.strictEqual(JSON.parse(mcp.body).params.name, 'correlate');
  assert.strictEqual(mcp.headers.Authorization, 'Bearer dugusa_testkey');
  assert.ok(!mcp.url.includes('dugusa_testkey'), 'key never in the URL');
});

test('free key: SHA256 goes to MCP enrich-ioc', async () => {
  reset(); setRoutes(freeMcp(mcpText({ found: true, type: 'hash', malware_family: 'X', confidence: 90, attribution: 'curated' })));
  const r = await I.lookupIOC('a'.repeat(64), opts());
  assert.strictEqual(r.status, 'found');
  assert.strictEqual(JSON.parse(calls.find((c) => c.url.endsWith('/mcp')).body).params.name, 'enrich-ioc');
});

test('pro key: REST correlate with Bearer header', async () => {
  reset(); setRoutes(proRest(rest(HELD)));
  const r = await I.lookupIOC('101.36.104.239', opts());
  assert.strictEqual(r.status, 'found');
  const c = calls.find((x) => x.url.includes('/search/correlate'));
  assert.strictEqual(c.headers.Authorization, 'Bearer dugusa_testkey');
});

test('verify check failing (500) is treated as not Pro: MCP lane', async () => {
  reset();
  setRoutes((m, u) => (u.includes('/api-keys/verify') ? { status: 500, body: '{}' } : mcpText(NOT_HELD)));
  const r = await I.lookupIOC('203.0.114.5', opts());
  assert.strictEqual(r.status, 'not-found');
  assert.ok(!calls.some((c) => c.url.includes('/search/correlate')));
});

test('no key: non-CVE lookup is unknown (nokey) with no network call', async () => {
  reset({ apiKey: '' }); setRoutes(() => { throw new Error('no call expected'); });
  assertUnknown(await I.lookupIOC('101.36.104.239', opts({ apiKey: '' })), 'nokey');
  assert.strictEqual(calls.length, 0);
});

// --- HTTP failure statuses -------------------------------------------------

test('401 on verify: unknown/auth', async () => {
  reset(); setRoutes((m, u) => (u.includes('/verify') ? { status: 401, body: { valid: false } } : mcpText(HELD)));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'auth');
});

test('401 on MCP: unknown/auth', async () => {
  reset(); setRoutes(freeMcp({ status: 401, body: { jsonrpc: '2.0', error: { code: -32001, message: 'invalid_api_key' } } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'auth');
});

test('403 on REST correlate: falls back to the free lane; if that fails, unknown, never clean', async () => {
  reset();
  setRoutes((m, u) => {
    if (u.includes('/verify')) return verify('pro');
    if (u.includes('/search/correlate')) return { status: 403, body: { success: false, error: 'requires professional+' } };
    if (u.endsWith('/mcp')) return { status: 500, body: '{}' };
    throw new Error('unexpected');
  });
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'http');
  assert.ok(calls.some((c) => c.url.endsWith('/mcp')));
});

test('403 on REST correlate then MCP answers: uses the MCP answer', async () => {
  reset();
  setRoutes((m, u) => {
    if (u.includes('/verify')) return verify('pro');
    if (u.includes('/search/correlate')) return { status: 403, body: { success: false } };
    return mcpText(NOT_HELD);
  });
  assert.strictEqual((await I.lookupIOC('203.0.114.6', opts())).status, 'not-found');
});

test('429 daily on REST: unknown/limit, and later scan lookups skip the network', async () => {
  reset(); setRoutes(proRest({ status: 429, body: { success: false, error: 'Daily rate limit exceeded' } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'limit');
  assert.strictEqual(I.state.limitKind, 'daily');
  const n = calls.length;
  assertUnknown(await I.lookupIOC('101.36.104.240', opts()), 'limit');
  assert.strictEqual(calls.length, n, 'no request after the daily limit');
});

test('MCP daily-limit result (HTTP 200, isError): unknown/limit', async () => {
  reset();
  setRoutes(freeMcp({ status: 200, body: { jsonrpc: '2.0', id: 1, result: { isError: true,
    content: [{ type: 'text', text: 'DugganUSA free-key daily limit reached (100 tool calls).' }] } } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'limit');
});

test('MCP 429 minute cap: unknown/limit', async () => {
  reset(); setRoutes(freeMcp({ status: 429, body: { error: { code: -32029 } } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'limit');
});

test('timeout: unknown/timeout', async () => {
  reset(); setRoutes((m, u) => (u.includes('/verify') ? verify('free') : 'timeout'));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'timeout');
});

test('network error: unknown/network', async () => {
  reset(); setRoutes((m, u) => (u.includes('/verify') ? verify('free') : 'error'));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'network');
});

test('bad JSON (REST): unknown/parse', async () => {
  reset(); setRoutes(proRest({ status: 200, body: '<html>oops' }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'parse');
});

test('bad JSON inside the MCP tool text: unknown/parse', async () => {
  reset(); setRoutes(freeMcp({ status: 200, body: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'not json' }] } } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'parse');
});

test('REST 200 with success:false: unknown, not clean', async () => {
  reset(); setRoutes(proRest({ status: 200, body: { success: false, error: 'API key required' } }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'parse');
});

test('5xx: unknown/http', async () => {
  reset(); setRoutes(proRest({ status: 502, body: 'bad gateway' }));
  assertUnknown(await I.lookupIOC('101.36.104.239', opts()), 'http');
});

// --- Response shapes -------------------------------------------------------

test('held: found (detection)', () => {
  const r = I.interpretCorrelate(HELD);
  assert.strictEqual(r.status, 'found');
  assert.match(r.detail, /config_probe/);
});

test('not held, complete: not-found', () => {
  assert.strictEqual(I.interpretCorrelate(NOT_HELD).status, 'not-found');
});

test('incomplete and not held: unknown/incomplete', () => {
  assertUnknown(I.interpretCorrelate({ ...NOT_HELD, incomplete: true }), 'incomplete');
  assertUnknown(I.interpretCorrelate({ ...NOT_HELD, strength: 'unknown' }), 'incomplete');
  assertUnknown(I.interpretCorrelate({ ...NOT_HELD, held_basis: 'unknown' }), 'incomplete');
});

test('incomplete but held: still found (exact presence wins)', () => {
  assert.strictEqual(I.interpretCorrelate({ ...HELD, incomplete: true }).status, 'found');
});

test('reference-only: reference, not a detection', () => {
  const r = I.interpretCorrelate({ held: true, held_in: ['iocs'], held_basis: 'reference-only', strength: 'reference-only' });
  assert.strictEqual(r.status, 'reference');
  assert.strictEqual(r.found, false);
});

test('parent (subdomain of a listed host): reference, not a detection', () => {
  const r = I.interpretCorrelate({ ...NOT_HELD, strength: 'adjacent-only', match: 'parent',
    parent: { domain: 'gerhodd.com', malware_family: 'Warden Stealer', confidence: 80 } });
  assert.strictEqual(r.status, 'reference');
  assert.match(r.detail, /gerhodd\.com/);
});

test('block_coverage only: reference, not a detection', () => {
  assert.strictEqual(I.interpretCorrelate({ ...NOT_HELD, block_coverage: true, covered_by: { cidr: '83.142.209.0/24' } }).status, 'reference');
});

test('missing held field: unknown/parse', () => {
  assertUnknown(I.interpretCorrelate({ strength: 'none' }), 'parse');
  assertUnknown(I.interpretCorrelate(null), 'parse');
  assertUnknown(I.interpretCorrelate({ held: 'false' }), 'parse');
});

test('enrich-ioc: found / historical / incomplete / parent / cidr / not found', () => {
  assert.strictEqual(I.interpretEnrich({ found: true, malware_family: 'X' }).status, 'found');
  assert.strictEqual(I.interpretEnrich({ found: true, historical: true }).status, 'reference');
  assert.strictEqual(I.interpretEnrich({ found: true, published: false }).status, 'reference');
  assertUnknown(I.interpretEnrich({ found: false, incomplete: true }), 'incomplete');
  assert.strictEqual(I.interpretEnrich({ found: false, parent_match: { domain: 'a.com' } }).status, 'reference');
  assert.strictEqual(I.interpretEnrich({ found: false, covered_by_cidr: { cidr: '1.2.3.0/24' } }).status, 'reference');
  assert.strictEqual(I.interpretEnrich({ found: false }).status, 'not-found');
  assertUnknown(I.interpretEnrich({}), 'parse');
});

test('KEV: exact cveID only; fuzzy neighbors are not a match; bad shape unknown', async () => {
  const list = (ids) => ({ success: true, data: { vulnerabilities: ids.map((cveID) => ({ cveID })) } });
  assert.strictEqual(I.interpretKev(list(['CVE-2021-45046', 'CVE-2021-44228']), 'CVE-2021-44228').status, 'found');
  assert.strictEqual(I.interpretKev(list(['CVE-2021-45046']), 'CVE-2021-44228').status, 'not-found');
  assertUnknown(I.interpretKev({ success: false }, 'CVE-2021-44228'), 'parse');
  reset({ apiKey: '' });
  setRoutes((m, u) => { assert.ok(u.includes('/threat-intel/kev/search')); return { status: 200, body: list(['CVE-2021-44228']) }; });
  const r = await I.lookupIOC('cve-2021-44228', opts({ apiKey: '' }));
  assert.strictEqual(r.status, 'found');
  assert.ok(!calls[0].headers.Authorization, 'public KEV route gets no key');
});

// --- Caching ---------------------------------------------------------------

test('failures are never cached; successes are', async () => {
  reset();
  let fail = true;
  setRoutes((m, u) => (u.includes('/verify') ? verify('free') : (fail ? { status: 502, body: '' } : mcpText(NOT_HELD))));
  assertUnknown(await I.lookupIOC('203.0.114.7', opts()));
  fail = false;
  assert.strictEqual((await I.lookupIOC('203.0.114.7', opts())).status, 'not-found');
  const n = calls.length;
  assert.strictEqual((await I.lookupIOC('203.0.114.7', opts())).status, 'not-found');
  assert.strictEqual(calls.length, n, 'second success served from cache');
});

test('concurrent lookups of the same value share one request', async () => {
  reset(); setRoutes(freeMcp(mcpText(NOT_HELD)));
  await Promise.all([I.lookupIOC('203.0.114.8', opts()), I.lookupIOC('203.0.114.8', opts())]);
  assert.strictEqual(calls.filter((c) => c.url.endsWith('/mcp')).length, 1);
});

// --- Scanning --------------------------------------------------------------

test('scan: clean wording only when every indicator was answered', async () => {
  reset(); setRoutes(freeMcp(mcpText(NOT_HELD)));
  const t = await I.scanDocument(doc('host 203.0.114.9 here'));
  assert.deepStrictEqual([t.threats, t.unverified, t.skipped, t.checked], [0, 0, 0, 1]);
  assert.match(I.statusText(t), /no listed indicators/);
});

test('scan: failures make the status NOT verified, never clean', async () => {
  reset(); setRoutes(freeMcp({ status: 502, body: '' }));
  const t = await I.scanDocument(doc('203.0.114.10'));
  assert.strictEqual(t.unverified, 1);
  assert.doesNotMatch(I.statusText(t), /no listed/);
});

test('scan: free-key cap skips the rest and says so', async () => {
  reset(); setRoutes(freeMcp(mcpText(NOT_HELD)));
  const ips = Array.from({ length: 8 }, (_, i) => '203.0.114.' + (20 + i)).join(' ');
  const t = await I.scanDocument(doc(ips));
  assert.strictEqual(t.checked, 5);
  assert.strictEqual(t.skipped, 3);
  assert.match(I.statusText(t), /not checked/);
  assert.strictEqual(calls.filter((c) => c.url.endsWith('/mcp')).length, 5);
});

test('scan: private, documentation and resolver addresses are never looked up', async () => {
  reset(); setRoutes(() => { throw new Error('no call expected'); });
  await I.scanDocument(doc('10.1.2.3 192.168.4.4 127.0.0.1 8.8.8.8 9.9.9.9 192.0.2.4 198.51.100.7 203.0.113.9 224.0.0.1 169.254.1.1'));
  assert.strictEqual(calls.length, 0);
});

test('scan: held -> Warning; reference-only -> Information; no link to a keyed URL', async () => {
  reset();
  setRoutes((m, u, body) => {
    if (u.includes('/verify')) return verify('free');
    const ind = JSON.parse(body).params.arguments.indicator;
    return ind === '203.0.114.30' ? mcpText(HELD) : mcpText({ held: true, held_basis: 'reference-only', strength: 'reference-only' });
  });
  const t = await I.scanDocument(doc('203.0.114.30 and 203.0.114.31'));
  assert.strictEqual(t.threats, 1);
  assert.strictEqual(t.references, 1);
  const d = [...diagnostics.values()][0];
  assert.strictEqual(d.length, 2);
  assert.deepStrictEqual(d.map((x) => x.severity).sort(), [1, 2]);
  for (const x of d) assert.ok(typeof x.code === 'string', 'diagnostic code carries no target link');
});

test('auto-scan: off for free keys and no key under "auto"; on for Pro', async () => {
  reset(); setRoutes(() => verify('free'));
  assert.strictEqual(await I.autoScanEnabled({ apiKey: 'k', apiUrl: API, autoScan: 'auto' }), false);
  reset(); setRoutes(() => verify('pro'));
  assert.strictEqual(await I.autoScanEnabled({ apiKey: 'k', apiUrl: API, autoScan: 'auto' }), true);
  assert.strictEqual(await I.autoScanEnabled({ apiKey: '', apiUrl: API, autoScan: 'on' }), false);
  assert.strictEqual(await I.autoScanEnabled({ apiKey: 'k', apiUrl: API, autoScan: 'off' }), false);
});

// --- Tor -------------------------------------------------------------------

test('Tor: missing hits array is unknown, never "not a relay"; fuzzy hits are not a relay', async () => {
  const cfg = { apiKey: 'k', apiUrl: API };
  reset(); setRoutes(() => ({ status: 200, body: { success: true, data: {} } }));
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'unknown');
  reset(); setRoutes(() => ({ status: 200, body: { success: true, data: { totalHits: 1, hits: [{ address: '89.247.27.1' }] } } }));
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'not-relay', 'whole result in one page, no exact match');
  reset(); setRoutes(() => ({ status: 200, body: { success: true, data: { hits: [{ address: '89.247.27.1' }] } } }));
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'unknown', 'no totalHits: absence not proven');
  reset(); setRoutes(() => ({ status: 200, body: { success: true, data: { hits: [{ address: '1.1.1.1', nickname: 'x' }] } } }));
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'relay');
  reset(); setRoutes(() => ({ status: 429, body: { error: 'Daily rate limit exceeded' } }));
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'unknown');
  reset(); setRoutes(() => 'timeout');
  assert.strictEqual((await I.torLookup('1.1.1.1', cfg)).status, 'unknown');
});

test('classifyIndicator', () => {
  assert.strictEqual(I.classifyIndicator('1.2.3.4'), 'ipv4');
  assert.strictEqual(I.classifyIndicator('CVE-2024-3400'), 'cve');
  assert.strictEqual(I.classifyIndicator('evil.example.ru'), 'domain');
  assert.strictEqual(I.classifyIndicator('d41d8cd98f00b204e9800998ecf8427e'), 'md5');
  assert.strictEqual(I.classifyIndicator('hello world'), null);
  void messages;
});

test('review R1/R2: tokens are classified whole; real hosts and IPs are still found', () => {
  const vals = I.extractIOCs(doc('a https://evil.example.ru/x b login.microsoftonline.com.evil-c2.top c 203.0.114.50:443 d evil.co.uk e CVE-2024-3400 f ' + 'b'.repeat(64)))
    .map((x) => x.type + ':' + x.value);
  assert.deepStrictEqual(vals, ['domain:evil.example.ru', 'ipv4:203.0.114.50', 'cve:CVE-2024-3400', 'sha256:' + 'b'.repeat(64)]);
  assert.strictEqual(I.classifyToken('login.microsoftonline.com.evil-c2.top'), null);
  assert.strictEqual(I.classifyToken('1.2.3.4.5'), null);
});

test('review R1: a 1 MB+ file is scanned partially and never reads clean', async () => {
  reset(); setRoutes((m, u) => (u.includes('/verify') ? verify('free') : mcpText(NOT_HELD)));
  const t = await I.scanDocument(doc('203.0.114.51 ' + 'x '.repeat(600 * 1024)));
  assert.strictEqual(t.checked, 1);
  assert.strictEqual(t.partial, 1);
  assert.doesNotMatch(I.statusText(t), /no listed indicators/);
});

test('review: zero indicators reads "no indicators to check", not "no listed indicators"', () => {
  assert.match(I.statusText({ threats: 0, references: 0, unverified: 0, skipped: 0, checked: 0 }), /no indicators to check/);
});

test('review R5: clean() removes link syntax', () => {
  assert.doesNotMatch(I.clean('[x](command:foo) `y` <a>'), /[\[\]()`<>]/);
});
