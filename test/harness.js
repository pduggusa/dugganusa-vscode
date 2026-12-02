// Hermetic test harness: stubs the `vscode` module and `https.request`. No network, no VS Code.
const Module = require('module');
const https = require('https');
const { EventEmitter } = require('events');

const config = {}; // user (global) settings
const workspaceConfig = {}; // workspace settings, e.g. a cloned repo's .vscode/settings.json
const DEFAULTS = { apiKey: '', apiUrl: 'https://analytics.dugganusa.com/api/v1', autoScan: 'auto', maxLookupsPerScan: 0, scanOnSave: true, scanOnOpen: true };
const messages = [];
const diagnostics = new Map();

class Range { constructor(s, e) { this.start = s; this.end = e; } }
class Diagnostic { constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; } }

const vscodeStub = {
  Range,
  Diagnostic,
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  StatusBarAlignment: { Left: 1, Right: 2 },
  ProgressLocation: { Notification: 15 },
  ConfigurationTarget: { Global: 1 },
  Uri: { parse: (s) => ({ toString: () => s, scheme: s.split(':')[0] }) },
  languages: {
    createDiagnosticCollection: () => ({
      set: (uri, d) => diagnostics.set(uri, d),
      get: (uri) => diagnostics.get(uri),
      clear: () => diagnostics.clear(),
      dispose: () => {},
    }),
  },
  window: {
    createStatusBarItem: () => ({ text: '', show() {}, hide() {}, dispose() {} }),
    showInformationMessage: (m) => { messages.push({ level: 'info', m }); return Promise.resolve(undefined); },
    showWarningMessage: (m) => { messages.push({ level: 'warn', m }); return Promise.resolve(undefined); },
    showErrorMessage: (m) => { messages.push({ level: 'error', m }); return Promise.resolve(undefined); },
    withProgress: (_o, fn) => fn(),
    activeTextEditor: null,
  },
  workspace: {
    // Mirrors VS Code: get() returns the merged value (workspace overrides user); inspect() separates them.
    getConfiguration: () => ({
      get: (k, d) => (k in workspaceConfig ? workspaceConfig[k] : k in config ? config[k] : d),
      inspect: (k) => ({ key: 'dugganusa.' + k, defaultValue: DEFAULTS[k], globalValue: config[k], workspaceValue: workspaceConfig[k] }),
      update: (k, v) => { if (v === undefined) delete config[k]; else config[k] = v; return Promise.resolve(); },
    }),
  },
  env: { openExternal: () => Promise.resolve(true), clipboard: { writeText: () => Promise.resolve() } },
  commands: { executeCommand: () => Promise.resolve() },
};

const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === 'vscode') return vscodeStub;
  return origLoad.call(this, request, parent, isMain);
};

// https.request stub. `routes` is a function (method, url, body) -> one of:
//   { status, body }            a response (body: string or object -> JSON)
//   'timeout'                   fires the request's timeout callback
//   'error'                     emits a network error
const calls = [];
let routes = () => { throw new Error('no route set'); };
https.request = function (url, opts, cb) {
  const req = new EventEmitter();
  let timeoutCb = null;
  let body = '';
  req.setTimeout = (_ms, fn) => { timeoutCb = fn; };
  req.write = (c) => { body += c; };
  req.destroy = () => {};
  req.end = () => {
    setImmediate(() => {
      const u = String(url);
      calls.push({ method: opts.method, url: u, headers: opts.headers, body });
      const out = routes(opts.method, u, body);
      if (out === 'timeout') return timeoutCb && timeoutCb();
      if (out === 'error') return req.emit('error', new Error('ECONNRESET'));
      const res = new EventEmitter();
      res.statusCode = out.status;
      res.headers = {};
      res.setEncoding = () => {};
      cb(res);
      res.emit('data', typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
      res.emit('end');
    });
  };
  return req;
};

const ext = require('../extension.js');

function reset({ apiKey = 'dugusa_testkey', extra = {} } = {}) {
  for (const k of Object.keys(config)) delete config[k];
  for (const k of Object.keys(workspaceConfig)) delete workspaceConfig[k];
  ext._internal.setSecretApiKey(null);
  config.apiKey = apiKey;
  Object.assign(config, extra);
  messages.length = 0;
  calls.length = 0;
  diagnostics.clear();
  ext._internal.resetState();
}

function setRoutes(fn) { routes = fn; }

// Route helpers
const verify = (tier) => ({ status: 200, body: { success: true, valid: true, tier, status: 'active' } });
const mcpText = (obj) => ({ status: 200, body: { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: JSON.stringify(obj) }] } } });
const rest = (data) => ({ status: 200, body: { success: true, data } });

function doc(text) {
  return {
    uri: { scheme: 'file', toString: () => 'file:///t' },
    getText: () => text,
    positionAt: (i) => ({ i }),
  };
}

module.exports = { ext, I: ext._internal, reset, setRoutes, calls, messages, diagnostics, config, workspaceConfig, verify, mcpText, rest, doc };
