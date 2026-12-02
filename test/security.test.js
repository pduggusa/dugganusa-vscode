// Proof tests for the 2026-12-02 security review: workspace settings cannot redirect the API key or
// burn the allowance, the key only goes to https://analytics.dugganusa.com, and the cap is clamped.
const test = require('node:test');
const assert = require('node:assert');
const pkg = require('../package.json');
const { I, reset, setRoutes, calls, config, workspaceConfig, verify, mcpText, doc } = require('./harness');

const NOT_HELD = { held: false, held_in: [], strength: 'none', incomplete: false, block_coverage: false };
const EVIL = 'https://evil.example.com/api/v1';

test('workspace apiUrl is ignored: lookups still go to analytics.dugganusa.com', async () => {
  reset();
  workspaceConfig.apiUrl = EVIL;
  const cfg = I.readConfig();
  assert.strictEqual(cfg.apiUrl, 'https://analytics.dugganusa.com/api/v1');
  setRoutes((m, u) => (u.includes('/verify') ? verify('free') : mcpText(NOT_HELD)));
  await I.scanDocument(doc('203.0.114.40'));
  assert.ok(calls.length > 0);
  for (const c of calls) assert.strictEqual(new URL(c.url).hostname, 'analytics.dugganusa.com');
});

test('workspace apiKey is ignored', () => {
  reset({ apiKey: '' });
  workspaceConfig.apiKey = 'dugusa_from_a_cloned_repo';
  assert.strictEqual(I.readConfig().apiKey, '');
});

test('a non-allowlisted apiUrl (even in user settings) gets no request, so no Authorization header', async () => {
  for (const bad of [EVIL, 'http://analytics.dugganusa.com/api/v1', 'https://analytics.dugganusa.com.evil.com/api/v1',
    'https://analytics.dugganusa.com@evil.com/api/v1', 'https://user:pw@analytics.dugganusa.com/api/v1',
    'https://analytics.dugganusa.com:8443/api/v1', 'https://www.dugganusa.com/api/v1']) {
    reset();
    config.apiUrl = bad;
    setRoutes(() => { throw new Error('no request may be made to ' + bad); });
    const cfg = I.readConfig();
    assert.strictEqual(cfg.apiUrl, bad.replace(/\/+$/, ''));
    for (const v of ['203.0.114.41', 'evil.example.ru', 'a'.repeat(64), 'CVE-2021-44228']) {
      const r = await I.lookupIOC(v, { apiKey: cfg.apiKey, apiUrl: cfg.apiUrl });
      assert.strictEqual(r.ok, false); assert.strictEqual(r.reason, 'apiurl');
    }
    assert.strictEqual(await I.getTier(cfg.apiKey, cfg.apiUrl), 'unknown');
    assert.strictEqual((await I.torLookup('1.2.3.4', cfg)).reason, 'apiurl');
    const t = await I.scanDocument(doc('203.0.114.42 CVE-2021-44228'));
    assert.strictEqual(t.checked, 0); assert.ok(t.unverified + t.skipped >= 1);
    assert.strictEqual(calls.length, 0, 'no request at all for ' + bad);
  }
});

test('httpRequest refuses a keyed request to any other host', async () => {
  reset();
  setRoutes(() => { throw new Error('must not be called'); });
  const r = await I.httpRequest('POST', 'https://evil.example.com/mcp', { headers: { Authorization: 'Bearer dugusa_x' }, body: '{}' });
  assert.strictEqual(r.ok, false); assert.strictEqual(r.refused, true);
  assert.strictEqual(calls.length, 0);
});

test('the allowlisted host does get the Authorization header (MCP lane)', async () => {
  reset();
  setRoutes((m, u) => (u.includes('/verify') ? verify('free') : mcpText(NOT_HELD)));
  await I.lookupIOC('203.0.114.43', { apiKey: 'dugusa_testkey', apiUrl: I.readConfig().apiUrl });
  const mcp = calls.find((c) => c.url === 'https://analytics.dugganusa.com/api/v1/mcp');
  assert.strictEqual(mcp.headers.Authorization, 'Bearer dugusa_testkey');
});

test('workspace autoScan and maxLookupsPerScan are ignored', async () => {
  reset();
  workspaceConfig.autoScan = 'on';
  workspaceConfig.maxLookupsPerScan = 1000;
  const cfg = I.readConfig();
  assert.strictEqual(cfg.autoScan, 'auto');
  assert.strictEqual(cfg.maxLookupsPerScan, 0);
  setRoutes(() => verify('free'));
  assert.strictEqual(await I.autoScanEnabled(cfg), false, 'a free key is not auto-scanned because a repo asked');
});

test('maxLookupsPerScan is clamped to 25 even from user settings', async () => {
  reset();
  config.maxLookupsPerScan = 1000;
  assert.strictEqual(I.readConfig().maxLookupsPerScan, 25);
  config.maxLookupsPerScan = -5;
  assert.strictEqual(I.readConfig().maxLookupsPerScan, 0);
  config.maxLookupsPerScan = 1000;
  setRoutes((m, u) => (u.includes('/verify') ? verify('free') : mcpText(NOT_HELD)));
  const ips = Array.from({ length: 40 }, (_, i) => '203.0.115.' + (10 + i)).join(' ');
  const t = await I.scanDocument(doc(ips));
  assert.strictEqual(t.checked, 25); assert.strictEqual(t.skipped, 15);
  assert.strictEqual(await I.scanCap(I.readConfig(), { workspace: true }), 25);
});

test('API key migrates from user settings to secret storage once, and the setting is cleared', async () => {
  reset({ apiKey: 'dugusa_legacy' });
  const store = new Map();
  const ctx = { secrets: { get: async (k) => store.get(k), store: async (k, v) => { store.set(k, v); }, delete: async (k) => { store.delete(k); } } };
  assert.strictEqual(await I.migrateApiKey(ctx), 'dugusa_legacy');
  assert.strictEqual(store.get('dugganusa.apiKey'), 'dugusa_legacy');
  assert.ok(!('apiKey' in config), 'plain-text setting cleared');
  assert.strictEqual(I.readConfig().apiKey, 'dugusa_legacy');
  // A second run keeps the stored key and does not need the setting.
  assert.strictEqual(await I.migrateApiKey(ctx), 'dugusa_legacy');
});

test('an existing secret wins over a later plain-text setting, which is still cleared', async () => {
  reset({ apiKey: 'dugusa_new_plaintext' });
  const store = new Map([['dugganusa.apiKey', 'dugusa_secret']]);
  const ctx = { secrets: { get: async (k) => store.get(k), store: async (k, v) => { store.set(k, v); }, delete: async () => {} } };
  assert.strictEqual(await I.migrateApiKey(ctx), 'dugusa_secret');
  assert.ok(!('apiKey' in config));
});

test('manifest: machine scope, untrusted-workspace restrictions, Set API Key command', () => {
  const props = pkg.contributes.configuration.properties;
  for (const k of ['dugganusa.apiUrl', 'dugganusa.apiKey', 'dugganusa.autoScan', 'dugganusa.maxLookupsPerScan']) {
    assert.strictEqual(props[k].scope, 'machine', k);
  }
  assert.strictEqual(props['dugganusa.maxLookupsPerScan'].maximum, 25);
  const uw = pkg.capabilities.untrustedWorkspaces;
  assert.strictEqual(uw.supported, 'limited');
  assert.deepStrictEqual(uw.restrictedConfigurations.sort(),
    ['dugganusa.apiKey', 'dugganusa.apiUrl', 'dugganusa.autoScan', 'dugganusa.maxLookupsPerScan']);
  assert.ok(pkg.contributes.commands.some((c) => c.command === 'dugganusa.setApiKey'));
});
