// Re-review round 3 of 041b1c5. Each test asserts the SAFE behavior; a failure is a finding.
// Run: node --test test/review3-findings.test.js
const test = require('node:test');
const assert = require('node:assert');
const { I, reset, setRoutes, verify, mcpText, doc } = require('./harness');

const NOT_HELD = { held: false, held_in: [], strength: 'none', incomplete: false, block_coverage: false, neighbors: { count: 0 } };
const C2 = '185.39.19.176';

// --- M1 scanner caps drop content silently (extension.js tokenCandidates: MAX_TOKEN_LEN / MAX_SUBPARTS) ---
// A token over 4,096 chars, or an indicator past the 64th sub-part, is never examined, yet the
// document is not marked partial, so the status reads clean / "no indicators to check".
for (const [name, hidden] of [
  ['>4096-char token', '-'.repeat(4100) + C2],
  ['65th dash-joined part', 'x-'.repeat(64) + C2],
]) {
  test('M1 an indicator hidden in a ' + name + ' is extracted or the scan is marked partial', async () => {
    reset();
    setRoutes((m, u) => (u.includes('/verify') ? verify('free') : mcpText(NOT_HELD)));
    const text = 'const a = "203.0.120.8";\nconst c2 = "' + hidden + '";\n';
    const vals = I.extractIOCs(doc(text)).map((x) => x.value);
    if (vals.includes(C2)) return;
    const t = await I.scanDocument(doc(text));
    const s = I.statusText(t);
    assert.ok(!/no listed indicators|no indicators to check/.test(s) && (t.partial || t.unverified || t.skipped),
      C2 + ' never examined, status: ' + s);
  });
}
