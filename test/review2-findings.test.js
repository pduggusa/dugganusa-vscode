// Re-review of 72e9623 (fixes for R1-R6). Each test asserts the SAFE behavior; a failure is a finding.
// Run: node --test test/review2-findings.test.js
const test = require('node:test');
const assert = require('node:assert');
const { ext, I, reset, setRoutes, messages, verify, rest, doc } = require('./harness');
const vscode = require('vscode'); // the harness stub

const NOT_HELD = { held: false, held_in: [], strength: 'none', incomplete: false, block_coverage: false, neighbors: { count: 0 } };

// --- N1 ReDoS moved into classifyToken: replace(/^[.\-_]+|[.\-_]+$/g) runs before the length check ---
test('N1 one token "a" + 64K dots + "a" is classified in under 1s (extension.js:52)', () => {
  const text = 'a' + '.'.repeat(65536) + 'a';
  const t0 = Date.now();
  I.extractIOCs(doc(text));
  const ms = Date.now() - t0;
  assert.ok(ms < 1000, 'extractIOCs blocked the extension host for ' + ms + ' ms');
});

// --- N2 workspace summary drops `partial`: a 1 MB-capped file reads as a clean info summary ---
test('N2 a partly scanned file makes the workspace summary NOT clean (extension.js:908-925)', async () => {
  reset();
  setRoutes((m, u) => (u.includes('/verify') ? verify('pro') : rest(NOT_HELD)));
  const big = { scheme: 'file', toString: () => 'file:///big', text: 'x '.repeat(600 * 1024) + ' 203.0.120.7' };
  stubWorkspaceEvents();
  vscode.workspace.findFiles = async () => [big];
  vscode.workspace.openTextDocument = async (uri) => ({ uri, getText: () => uri.text, positionAt: (i) => ({ i }) });
  const reg = {};
  vscode.commands.registerCommand = (id, fn) => { reg[id] = fn; return { dispose() {} }; };
  ext.activate(fakeContext());
  await new Promise((r) => setTimeout(r, 30));
  messages.length = 0;
  await reg['dugganusa.scanWorkspace']();
  const summary = messages.find((m) => m.m.includes('scanned 1 file'));
  assert.ok(summary, 'no summary');
  assert.ok(summary.level === 'warn' && /not verified|only the first|partly/i.test(summary.m), 'summary: ' + summary.level + ' ' + summary.m);
});

// --- N3 tokenizer regressions: indicators the 1ba4408 regexes caught are now silently missed ---
test('N3 hashes glued to ".exe"/"-name" and IP ranges are still extracted (extension.js:51-65)', () => {
  const h = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'.replace(/^e3/, 'f3');
  const cases = [[h + '.exe', h], [h + '-dropper', h], ['185.39.19.176-185.39.19.180', '185.39.19.176']];
  for (const [text, want] of cases) {
    const vals = I.extractIOCs(doc(text)).map((x) => x.value.toLowerCase());
    assert.ok(vals.includes(want), JSON.stringify(text) + ' -> ' + JSON.stringify(vals));
  }
});

// --- N4 global suppression: any file the user saves while a workspace scan runs is never auto-scanned ---
test('N4 a save outside the workspace scan set is still auto-scanned (extension.js:986)', async () => {
  reset();
  let lookups = 0;
  let release;
  const gate = new Promise((r) => { release = r; });
  setRoutes((m, u) => (u.includes('/verify') ? verify('pro') : (lookups++, rest(NOT_HELD))));
  const saved = stubWorkspaceEvents('save');
  vscode.workspace.findFiles = async () => { await gate; return []; }; // a slow workspace scan
  vscode.workspace.openTextDocument = async (uri) => ({ uri, getText: () => '', positionAt: (i) => ({ i }) });
  const reg = {};
  vscode.commands.registerCommand = (id, fn) => { reg[id] = fn; return { dispose() {} }; };
  ext.activate(fakeContext());
  await new Promise((r) => setTimeout(r, 30));
  const p = reg['dugganusa.scanWorkspace']();
  lookups = 0;
  const other = { uri: { scheme: 'file', toString: () => 'file:///elsewhere/new.js' }, getText: () => 'x 203.0.121.9', positionAt: (i) => ({ i }) };
  for (const h of saved) h(other);
  await new Promise((r) => setTimeout(r, 50));
  release(); await p;
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(lookups >= 1, 'saved file was never scanned (lookups=' + lookups + ')');
});

function fakeContext() {
  return { subscriptions: [], globalState: { get: () => true, update: () => Promise.resolve() },
    secrets: { get: async () => undefined, store: async () => {}, delete: async () => {}, onDidChange: () => ({ dispose() {} }) } };
}
function stubWorkspaceEvents(which = 'open') {
  const hs = [];
  vscode.workspace.onDidOpenTextDocument = (h) => { if (which === 'open') hs.push(h); return { dispose() {} }; };
  vscode.workspace.onDidSaveTextDocument = (h) => { if (which === 'save') hs.push(h); return { dispose() {} }; };
  vscode.workspace.onDidChangeConfiguration = () => ({ dispose() {} });
  return hs;
}
