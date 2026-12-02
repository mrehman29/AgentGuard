// Run by tests/test_console.py: the console's wording and rules, without a browser.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const View = require('../../app/static/access.js');

const admin = { name: 'alice', role: 'admin', auth_mode: 'required', csrf_token: 'c' };
const client = { name: 'ops-bot', role: 'client', auth_mode: 'required', csrf_token: 'c' };
const local = { name: 'local', role: 'admin', auth_mode: 'disabled', csrf_token: null };

const budget = (spent = 0.038, reserved = 0, extra = {}) => ({
  session_id: 'demo', spent_gbp: 0, reserved_gbp: 0, cap_gbp: 0.05, remaining_gbp: 0.05,
  global_spent_gbp: 0.00111, global_cap_gbp: 0.5, is_exceeded: false,
  client_spent_gbp: spent, client_reserved_gbp: reserved, client_cap_gbp: 0.1, ...extra,
});
const asClient = (value) => ({ ...value, global_spent_gbp: null, global_cap_gbp: null });
const WITHHELD = 'Budget cap: the call was not made.';   // core/budget_store.py
const state = (spent, reserved) => View.allowance(budget(spent, reserved)).state;

test('unsafe requests send the CSRF token, or the console header without one', () => {
  assert.deepEqual(View.unsafeHeaders('abc'), { 'X-CSRF-Token': 'abc' });
  assert.deepEqual(View.unsafeHeaders(null), { 'X-Requested-With': 'AgentGuard' });
});

test('sign-in failures have distinct messages', () => {
  const kinds = [401, 422, 429, 503, 500, 403, undefined].map(View.signInFailure);
  assert.deepEqual(kinds, [
    'rejected', 'rejected', 'busy', 'unavailable', 'unavailable', 'unavailable', 'unavailable']);
  const titles = Object.values(View.SIGN_IN_MESSAGES).map((m) => m.title);
  assert.equal(new Set(titles).size, 4);
  // Colour is never the only signal.
  for (const title of titles) assert.match(title, /^[✕!] /);
});

test('the allowance is what is left, with its states', () => {
  assert.equal(state(0.038, 0), 'normal');
  assert.equal(state(0.09, 0), 'normal');       // exactly 10% left is not low
  assert.equal(state(0.0901, 0), 'low');
  assert.equal(state(0.05, 0.05), 'held');      // zero only because of running calls
  assert.equal(state(0.05, 0.07), 'held');
  assert.equal(state(0.1, 0), 'used');
  assert.equal(state(0.12, 0.01), 'used');      // committed spend over the cap
  assert.equal(View.allowance(budget(0.12)).left, 0);
  assert.equal(View.allowance(null).state, 'unknown');
  const none = budget(0, 0, { client_cap_gbp: null, client_spent_gbp: null });
  assert.equal(View.allowance(none).state, 'none');
  assert.equal(View.allowance({ ...budget(), client_cap_gbp: 0, client_spent_gbp: 0 }).state, 'used');
});

test('identity bar wording and tone for each role', () => {
  const bar = (viewer, spent, reserved) => (
    View.identity(viewer, View.allowance(budget(spent, reserved))));
  assert.deepEqual(bar(admin, 0, 0),
    { text: 'alice · admin · own allowance £0.10000 of £0.10000', tone: 'normal' });
  assert.deepEqual(bar(client, 0.038, 0),
    { text: 'ops-bot · client · allowance £0.06200 of £0.10000 left', tone: 'normal' });
  assert.deepEqual(bar(client, 0.0992, 0),
    { text: 'ops-bot · client · allowance low: £0.00080 of £0.10000 left', tone: 'low' });
  assert.deepEqual(bar(admin, 0.0992, 0),
    { text: 'alice · admin · own allowance low: £0.00080 of £0.10000 left', tone: 'low' });
  assert.deepEqual(bar(client, 0.1, 0), {
    text: 'ops-bot · client · allowance used up. Ask an administrator to reset it.',
    tone: 'used' });
  assert.equal(bar(admin, 0.1, 0).text,
    'alice · admin · own allowance used up. Choose your name in View, then Reset client.');
  assert.deepEqual(bar(client, 0.05, 0.05), {
    text: 'ops-bot · client · £0.00000 available now: running calls hold the rest',
    tone: 'low' });
  assert.equal(View.identity(client, View.allowance(null)).text, 'ops-bot · client · allowance —');
});

test('the meter shows what is left, and unknown as a dash', () => {
  const meter = (value) => View.meter(View.allowance(value));
  const { now, percent, ...rest } = meter(budget(0.038));
  assert.ok(Math.abs(now - 0.062) < 1e-9 && Math.abs(percent - 62) < 1e-9);
  assert.deepEqual(rest, { max: 0.1, text: '£0.06200 of £0.10000 left', low: false });
  assert.equal(meter(budget(0.0992)).low, true);
  assert.equal(meter(budget(0.1)).percent, 0);
  assert.deepEqual(meter(null), { now: null, max: null, percent: 0, text: '—', low: false });
});

test('allowance changes are announced at low and used up only', () => {
  const say = (previous, spent, reserved = 0) => (
    View.allowanceAnnouncement(previous, View.allowance(budget(spent, reserved))));
  assert.equal(say('normal', 0.0992), 'Allowance low: £0.00080 of £0.10000 left.');
  assert.equal(say('low', 0.0992), '');
  assert.equal(say('low', 0.1), 'Allowance used up.');
  assert.equal(say('used', 0.038), '');
  assert.equal(say('normal', 0.05, 0.05), '');
});

test('clients are shown no global figure anywhere', () => {
  const value = asClient(budget());
  const texts = [
    View.headerDetail(client, value), View.cardLine(client, value),
    View.cardLine(client, null), View.headerDetail(client, null),
    View.identity(client, View.allowance(value)).text,
    View.refusalReason(WITHHELD, value), View.cardNote('cap', value).text,
  ];
  for (const text of texts) assert.doesNotMatch(text, /global|£—\.|null|NaN/i, text);
  assert.equal(texts[0], 'Available now £0.05000');
  assert.equal(texts[1], 'Your allowance £0.06200 of £0.10000 left');
  assert.equal(View.cardLine(client, asClient(budget(0.05, 0.05))),
    'Allowance: £0.00000 available of £0.10000');
});

test('admins and disabled mode see global figures and their own namespace', () => {
  assert.equal(View.headerDetail(admin, budget()),
    'Available now £0.05000 · Global £0.00111 / £0.50');
  assert.equal(View.cardLine(local, budget()), 'Global £0.00111 / £0.50 · all sessions');
  assert.equal(View.headerSession(admin, 'demo'), 'your demo');
  assert.equal(View.headerSession(client, 'demo'), 'demo');
  assert.equal(View.headerSession(local, 'demo'), 'demo');
  assert.equal(View.globalCap(0.1234), '£0.1234');
});

test('a budget refusal names the cause that the server names, and no other', () => {
  const value = budget(0, 0, { remaining_gbp: 0.0008, is_exceeded: true });
  assert.equal(View.refusalCause(WITHHELD), 'cap');
  assert.equal(View.refusalReason(WITHHELD, value),
    'Budget cap: the call was not made. Available now £0.00080.');
  assert.deepEqual(View.cardNote('cap', value),
    { text: 'Budget cap: the call was not made', alert: true });
  for (const kind of ['session', 'client', 'global', 'client daily', 'client monthly',
    'global daily', 'global monthly']) {
    const reached = `Budget cap: the ${kind} cap is reached.`;
    const passed = `Budget cap: this call could exceed the ${kind} cap, so it was not made.`;
    for (const reason of [reached, passed]) {
      assert.equal(View.refusalCause(reason), kind);
      assert.equal(View.refusalReason(reason, value), `${reason} Available now £0.00080.`);
    }
    assert.deepEqual(View.cardNote(kind, value), {
      text: `Circuit breaker open: next call would exceed the ${kind} cap`, alert: true });
  }
  const largest = "Budget cap: the call's largest cost is above any cap, so it was not made.";
  assert.equal(View.refusalCause(largest), 'cap');
  const block = `${View.BLOCK_PREFIX}. An operator must unblock it.`;
  assert.equal(View.refusalCause(block), 'block');
  assert.equal(View.refusalReason(block, value), block);   // an allowance does not help
  assert.equal(View.breakerWord('block'), 'MODEL BLOCKED');
  assert.equal(View.breakerWord('client'), 'BREAKER OPEN');
  assert.equal(View.available(budget(0, 0, { remaining_gbp: -0.1 })), '£0.00000');
});

test('card 4 note without a refusal', () => {
  const note = (value) => View.cardNote(null, value).text;
  assert.equal(note(null), 'Loading budget…');
  assert.equal(note(budget()), 'Within budget');
  assert.equal(note(budget(0.1)), 'Budget cap: allowance used up');
  assert.equal(note(budget(0.05, 0.05)), 'Waiting for running calls');
  assert.equal(note(budget(0, 0, { is_exceeded: true })), 'Budget cap reached');
  const blocked = { blocked_models: ['gemini/one', 'openai/two'] };
  const named = 'A model is blocked after a charge above its reservation.'
    + ' Blocked: gemini/one, openai/two.';
  assert.equal(note(budget(0, 0, blocked)), named);
  assert.equal(note(budget(0.05, 0.05, blocked)), named);
  assert.equal(note(budget(0, 0, { ...blocked, is_exceeded: true })), 'Budget cap reached');
  assert.equal(note(budget(0.1, 0, blocked)), 'Budget cap: allowance used up');
  for (const hidden of [null, undefined, []]) {
    assert.equal(note(budget(0, 0, { blocked_models: hidden })), 'Within budget');
  }
});

test('view options, ledger and reset rules', () => {
  const names = ['alice', 'local', 'ops-bot'];
  assert.deepEqual(View.viewOptions(names, admin).map((o) => o.text),
    ['All clients', 'alice (you)', 'local', 'ops-bot']);
  assert.deepEqual(View.viewOptions([], admin).map((o) => o.value), ['', 'alice', 'local']);
  assert.deepEqual(View.viewOptions(['local'], local).map((o) => o.text), ['All clients', 'local']);
  assert.deepEqual(['', 'local', 'alice', 'ops-bot'].map(View.canResetClient),
    [false, false, true, true]);
  assert.equal(View.ledgerTitle(admin, ''), 'LEDGER · ALL CLIENTS · newest last');
  assert.equal(View.ledgerTitle(local, 'ops-bot'), 'LEDGER · ops-bot · newest last');
  assert.equal(View.ledgerTitle(client, ''), 'LEDGER · YOUR SESSIONS · newest last');
  assert.equal(View.ledgerSession(admin, 'ops-bot', 'demo'), 'ops-bot/demo');
  assert.equal(View.ledgerSession(client, 'ops-bot', 'demo'), 'demo');
  assert.equal(View.viewAllowance(View.allowance(budget()), false), '£0.06200 of £0.10000 left');
  assert.equal(View.viewAllowance(View.allowance(budget()), true), '£0.06200 left (old)');
  assert.equal(View.viewAllowance(View.allowance(null), true), '—');
});

test('only a definite refusal says that nothing changed', () => {
  for (const status of [400, 403, 422, 429]) {
    assert.equal(View.resetFailed(status), '✕ Reset refused. Nothing changed.');
  }
  for (const status of [undefined, 500, 502, 503, 200]) {
    assert.equal(View.resetFailed(status), '✕ Reset not confirmed. Retry.');
  }
});

test('another caller behind the cookie is noticed', () => {
  assert.equal(View.sameViewer(admin, { ...admin }), true);
  for (const change of [{ name: 'bob' }, { role: 'client' }, { csrf_token: 'd' },
    { auth_mode: 'disabled' }]) {
    assert.equal(View.sameViewer(admin, { ...admin, ...change }), false);
  }
});

const url = 'http://127.0.0.1:8000/mcp';
const http = { type: 'http', url, headers: { Authorization: 'Bearer <your key>' } };
const stdio = {
  command: '/srv/ag/.venv/bin/python', args: ['/srv/ag/app/mcp_stdio.py'],
  script_path: '/srv/ag/app/mcp_stdio.py', cwd: '/srv/ag',
};
const server = (text) => JSON.parse(text).mcpServers.agentguard;

test('required mode, client: HTTP with a placeholder, no stdio and no paths', () => {
  const mcp = { url, http };
  const dialog = View.dialog(mcp);
  assert.deepEqual(server(View.copyText(mcp)), http);
  assert.deepEqual(server(View.cardText(mcp)), http);
  assert.equal(dialog.stdio, false);
  assert.equal(dialog.copy, 'Copy config');
  assert.equal(View.shortLine(mcp), 'HTTP …:8000/mcp with Bearer <your key>');
  for (const text of [dialog.text, View.footLine(mcp), View.cardText(mcp)]) {
    assert.doesNotMatch(text, /stdio|command|\/srv/);
  }
});

test('required mode, admin: HTTP is copied, stdio is marked local and shortened', () => {
  const mcp = { url, http, ...stdio, stdio: { local: true } };
  const dialog = View.dialog(mcp);
  assert.deepEqual(server(View.copyText(mcp)), http);
  assert.equal(dialog.copy, 'Copy HTTP');
  assert.equal(dialog.stdio, true);
  assert.match(dialog.text, /local only, separate sessions, not charged to a client/);
  assert.match(dialog.text, /command: <path>\/\.venv\/bin\/python {3}args: <path>\/app\/mcp_stdio\.py/);
  assert.doesNotMatch(dialog.text, /\/srv/);
  assert.deepEqual(server(View.stdioText(mcp)),
    { command: stdio.command, args: [stdio.script_path] });
});

test('disabled mode keeps stdio', () => {
  const mcp = { url, ...stdio };
  assert.equal(View.copyText(mcp), View.stdioText(mcp));
  assert.equal(View.shortLine(mcp), `stdio, or HTTP at ${url}`);
  assert.equal(View.dialog(mcp).stdio, false);
  assert.match(View.dialog(mcp).text, /mcp_stdio\.py/);
});

test('the disabled-mode banner has a short form', () => {
  assert.match(View.disabledBanner(false), /^⚠ Sign-in is off: .*Local use only\.$/);
  assert.equal(View.disabledBanner(true),
    '⚠ Sign-in is off: anyone on this computer is administrator.');
});

test('daily and monthly figures: global for admins, the allowance for clients (#39)', () => {
  const periods = budget(0.02, 0.01, {
    global_monthly_spent_gbp: 1.5, global_monthly_cap_gbp: 5,
    client_monthly_spent_gbp: 0.3, client_monthly_reserved_gbp: 0.1, client_monthly_cap_gbp: 1,
  });
  assert.equal(View.headerDetail(admin, periods),
    'Available now £0.05000 · Global today £0.00111 / £0.50 · month £1.50000 / £5.00');
  const theirs = { ...asClient(periods), global_monthly_spent_gbp: null, global_monthly_cap_gbp: null };
  assert.equal(View.cardLine(client, theirs),
    'Your allowance £0.07000 of £0.10000 left · month £0.60000 of £1.00000 left');
  assert.doesNotMatch(View.headerDetail(client, theirs), /global|month/i);
});

test('active budget alerts are one line, and none is nothing (#39)', () => {
  assert.equal(View.alertLine(null), '');
  assert.equal(View.alertLine(budget()), '');
  assert.equal(View.alertLine(budget(0, 0, { alerts: [
    { scope: 'session', window: 'session', used_gbp: 0.04, cap_gbp: 0.05, pct: 80 },
    { scope: 'client', window: 'monthly', used_gbp: 0.9, cap_gbp: 1, pct: 90 },
  ] })), '⚠ Session budget at 80% · Client monthly budget at 90%');
});

test('budget limit fields: empty clears, and only valid values are sent (#39)', () => {
  assert.equal(View.limitValue(''), null);
  assert.equal(View.limitValue('  '), null);
  assert.equal(View.limitValue('0.5'), 0.5);
  for (const bad of ['0', '-1', 'x', 'Infinity', 'NaN']) assert.equal(View.limitValue(bad), undefined);
  assert.equal(View.limitValue('0', true), 0);
  assert.equal(View.limitValue('99', true), 99);
  for (const bad of ['100', '-1', '5.5']) assert.equal(View.limitValue(bad, true), undefined);
  assert.equal(View.limitField({ cap_gbp: 1, source: 'override' }), '1');
  assert.equal(View.limitField({ cap_gbp: 1, source: 'default' }), '');
  assert.equal(View.limitUse({ cap_gbp: 1, source: 'default', spent_gbp: 0.25, reserved_gbp: 0 }),
    '£0.25000 spent, £0.00000 reserved of £1.00000 (default)');
});
