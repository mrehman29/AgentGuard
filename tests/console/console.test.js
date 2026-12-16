// console.js against a stand-in page: what it sends, and what it removes. Layout,
// focus and drawing need a browser and are not tested here.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const STATIC = path.join(__dirname, '../../app/static');
const KEY = `ag_0123456789ab_${'k'.repeat(43)}`;

/* Just enough of an element. Anything the script writes is simply kept. */
function element(id = '') {
  const listeners = {};
  const children = [];
  const base = {
    id,
    dataset: {},
    style: {},
    options: [],
    children,
    value: '',
    textContent: '',
    hidden: false,
    isConnected: true,
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    get childElementCount() { return children.length; },
    // Not enumerable work: a failed assertion must be able to print an element.
    get firstElementChild() { return (this.child ??= { style: {} }); },
    get lastElementChild() { return children.at(-1); },
    addEventListener: (type, handler) => { listeners[type] = handler; },
    fire: (type) => listeners[type]?.({ preventDefault() {} }),
    append: (...items) => children.push(...items),
    insertBefore: (item) => children.push(item),
    replaceChildren(...items) { children.splice(0, children.length, ...items); },
    setAttribute() {},
    removeAttribute() {},
    querySelector: () => element(),
    querySelectorAll: () => [],
    getClientRects: () => [1],
    cloneNode: () => element(),
    remove() { base.removed?.(id); },
    focus() { base.focused?.(id); },
  };
  return base;
}

const reply = (status, body) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => body,
});

/* Loads the console with a fake server. `routes` maps "METHOD path" to a reply. */
function load(routes) {
  const elements = new Map();
  const requests = [];
  const intervals = new Set();
  const timers = new Set();
  const page = { focus: '', storageUsed: false };
  const outside = new Set(['signin', 'signin-checking', 'signin-form', 'signin-message',
    'signin-title', 'signin-body', 'key-input', 'btn-show-key', 'btn-signin',
    'console-root', 'console-template']);
  const root = () => byId('console-root');
  function byId(id) {
    // The console's elements exist only while it is in the page.
    if (!outside.has(id) && root().childElementCount === 0) return null;
    if (!elements.has(id)) {
      const made = element(id);
      made.focused = (name) => { page.focus = name; };
      made.removed = (name) => elements.set(name, null);
      elements.set(id, made);
    }
    return elements.get(id);
  }
  const template = byId('console-template');
  template.content = element();
  root().replaceChildren = (...items) => {
    root().children.splice(0, root().childElementCount, ...items);
    for (const id of [...elements.keys()]) if (!outside.has(id)) elements.delete(id);
  };
  const forbidden = new Proxy({}, { get() { page.storageUsed = true; return () => null; } });
  const context = {
    console: { error() {}, log() {} },
    document: {
      getElementById: byId,
      querySelectorAll: () => [],
      createElement: () => element(),
      addEventListener() {},
      fonts: { ready: Promise.resolve() },
      activeElement: null,
    },
    window: {
      matchMedia: () => ({ matches: false, addEventListener() {} }),
      addEventListener() {},
    },
    localStorage: forbidden,
    sessionStorage: forbidden,
    navigator: {},
    Option: function Option(text, value) { return { text, value }; },
    AbortController,
    DOMException,
    TextDecoder,
    setTimeout: (handler, ms) => { const timer = { handler, ms }; timers.add(timer); return timer; },
    clearTimeout: (timer) => timers.delete(timer),
    setInterval: (handler) => { intervals.add(handler); return handler; },
    clearInterval: (handler) => intervals.delete(handler),
    fetch: async (url, options = {}) => {
      const method = options.method ?? 'GET';
      requests.push({
        method, url, headers: options.headers ?? {}, body: options.body, signal: options.signal });
      const route = routes[`${method} ${url.split('?')[0]}`];
      if (route === undefined) return reply(503, {});
      return typeof route === 'function' ? route(url) : route;
    },
  };
  context.globalThis = context;
  vm.createContext(context);
  for (const name of ['access.js', 'console.js']) {
    vm.runInContext(fs.readFileSync(path.join(STATIC, name), 'utf8'), context, { filename: name });
  }
  return {
    byId,
    requests,
    intervals,
    timers,
    page,
    // What is waiting on a timer of this length happens now.
    expire: async (ms) => {
      for (const timer of [...timers]) {
        if (timer.ms === ms && timers.delete(timer)) timer.handler();
      }
      await settle();
    },
    open: () => root().childElementCount > 0,
    run: (code) => vm.runInContext(code, context),
    // A timer cleared by an earlier one does not fire.
    tick: async () => {
      for (const handler of [...intervals]) if (intervals.has(handler)) await handler();
      await settle();
    },
  };
}

const settle = () => new Promise((resolve) => { setImmediate(resolve); });

const viewer = (role, extra = {}) => ({
  name: role === 'admin' ? 'alice' : 'ops-bot', role, auth_mode: 'required',
  csrf_token: 'csrf-1', ...extra,
});
const budget = {
  session_id: 'demo', prompt_tokens: 0, candidates_tokens: 0, thoughts_tokens: 0, total_tokens: 0,
  spent_gbp: 0, reserved_gbp: 0, cap_gbp: 0.05, remaining_gbp: 0.05, global_spent_gbp: null,
  global_cap_gbp: null, is_exceeded: false, client_id: 'ops-bot', client_spent_gbp: 0,
  client_reserved_gbp: 0, client_cap_gbp: 0.1,
};
const config = {
  presets: [], providers: ['docker', 'cloudrun'], default_provider: 'x',
  mcp: { url: 'u', command: 'c', args: [], cwd: '/' },
};
// As an admin in required mode is given it: HTTP and stdio.
const both = {
  url: 'http://127.0.0.1:1/mcp', command: 'python', args: ['/x/app.py'], script_path: '/x/app.py',
  cwd: '/x', http: { type: 'http', url: 'http://127.0.0.1:1/mcp', headers: { A: 'Bearer' } },
};
const signedIn = (who, extra = {}) => ({
  'GET /api/auth/session': reply(200, who),
  'GET /api/budget/demo': reply(200, { ...budget, client_id: who.name }),
  'GET /api/ledger/recent': reply(200, []),
  'GET /api/clients': reply(200, { clients: ['alice', 'local', 'ops-bot'] }),
  ...extra,
});

test('without a session the plain sign-in is shown and no console exists', async () => {
  const app = load({ 'GET /api/auth/session': reply(401, {}) });
  await settle();
  assert.equal(app.open(), false);
  assert.equal(app.byId('signin-form').hidden, false);
  assert.equal(app.byId('signin-title').textContent, '');
  assert.equal(app.page.focus, 'key-input');
  assert.equal(app.requests.length, 1);
});

test('an unreachable session check says so', async () => {
  const app = load({ 'GET /api/auth/session': () => { throw new TypeError('refused'); } });
  await settle();
  assert.equal(app.byId('signin-title').textContent, '! Could not complete sign-in');
});

for (const [status, title, kept] of [
  [401, '✕ Key not accepted', ''],
  [429, '! Too many attempts', KEY],
  [503, '! Could not complete sign-in', KEY],
]) {
  test(`sign-in answered ${status}`, async () => {
    const app = load({
      'GET /api/auth/session': reply(401, {}),
      'POST /api/auth/login': reply(status, {}),
    });
    await settle();
    app.byId('key-input').value = KEY;
    app.byId('signin-form').fire('submit');
    await settle();
    assert.equal(app.byId('signin-title').textContent, title);
    assert.equal(app.byId('key-input').value, kept);
    assert.equal(app.page.focus, 'key-input');
  });
}

test('the key travels once, in the body, and is not kept', async () => {
  const app = load({
    ...signedIn(viewer('client')),
    'GET /api/auth/session': reply(401, {}),
    'POST /api/auth/login': reply(200, viewer('client')),
  });
  await settle();
  app.byId('key-input').value = `  ${KEY}  `;
  app.byId('signin-form').fire('submit');
  app.byId('signin-form').fire('submit');       // ignored while submitting
  await settle();
  const logins = app.requests.filter((r) => r.url === '/api/auth/login');
  assert.equal(logins.length, 1);
  assert.deepEqual(JSON.parse(logins[0].body), { key: KEY });
  assert.equal(logins[0].headers['X-Requested-With'], 'AgentGuard');
  const rest = app.requests.filter((r) => r.url !== '/api/auth/login');
  assert.doesNotMatch(JSON.stringify(rest), /ag_0123/);
  assert.equal(app.byId('key-input').value, '');
  assert.equal(app.page.storageUsed, false);
  assert.equal(app.open(), true);
  assert.equal(app.page.focus, 'prompt-input');
});

test('a client console asks for no client list and has no reset controls', async () => {
  const app = load(signedIn(viewer('client')));
  await settle();
  assert.equal(app.requests.some((r) => r.url.startsWith('/api/clients')), false);
  // The stand-in removes only what is named: view-box holds the selector.
  for (const id of ['btn-reset', 'btn-reset-client', 'view-box']) {
    assert.ok(app.byId(id) === null, id);
  }
});

for (const [name, who, header] of [
  ['signed in', viewer('admin'), { 'X-CSRF-Token': 'csrf-1' }],
  ['disabled mode', viewer('admin', { name: 'local', auth_mode: 'disabled', csrf_token: null }),
    { 'X-Requested-With': 'AgentGuard' }],
]) {
  test(`state-changing requests, ${name}`, async () => {
    const app = load(signedIn(who, {
      'POST /api/budget/demo/reset': reply(200, budget),
      'POST /api/run': reply(500, {}),
    }));
    await settle();
    app.byId('btn-reset').fire('click');
    await settle();
    app.byId('prompt-input').value = 'hello';
    app.byId('btn-run').fire('click');
    await settle();
    const posts = app.requests.filter((r) => r.method === 'POST');
    assert.equal(posts.length, 2);
    for (const post of posts) {
      const { 'Content-Type': _, ...sent } = post.headers;
      assert.deepEqual({ ...sent }, header);
    }
  });
}

test('a 401 during use removes the console and says the session ended', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  assert.equal(app.open(), true);
  routes['GET /api/auth/session'] = reply(401, {});
  await app.tick();
  assert.equal(app.open(), false);
  assert.equal(app.intervals.size, 0);
  assert.equal(app.byId('signin').hidden, false);
  assert.equal(app.byId('signin-title').textContent, '! Your session has ended');
});

test('an answer that arrives after the session ended is dropped', async () => {
  let answer;
  const routes = signedIn(viewer('client'), {
    'GET /api/ledger/recent': () => new Promise((resolve) => { answer = resolve; }),
    'GET /api/budget/demo': reply(401, {}),
  });
  const app = load(routes);
  await settle();
  assert.equal(app.open(), false);
  answer(reply(200, [{ client: 'ops-bot', session_id: 'demo' }]));
  await settle();
  assert.equal(app.open(), false);
});

for (const [name, change] of [
  ['another name', { name: 'bob' }],
  ['a new session', { csrf_token: 'csrf-2' }],
]) {
  test(`the cookie replaced by ${name} ends this console`, async () => {
    const routes = signedIn(viewer('client'));
    const app = load(routes);
    await settle();
    routes['GET /api/auth/session'] = reply(200, viewer('client', change));
    await app.tick();
    assert.equal(app.open(), false);
  });
}

const deferred = () => {
  const made = {};
  made.promise = new Promise((resolve, reject) => Object.assign(made, { resolve, reject }));
  return made;
};
const lost = () => { throw new TypeError('connection lost'); };

async function signOutAnswered(logout, check) {
  const routes = signedIn(viewer('client'), { 'POST /api/auth/logout': logout });
  const app = load(routes);
  await settle();
  routes['GET /api/auth/session'] = check;
  app.byId('btn-signout').fire('click');
  await settle();
  return { app, routes };
}

async function signsOut({ app, routes }) {
  routes['POST /api/auth/logout'] = reply(200, {});
  app.byId('btn-signout').fire('click');
  await settle();
  assert.equal(app.open(), false);
  assert.equal(app.byId('signin-title').textContent, '');
}

for (const [name, logout] of [['refused', reply(503, {})], ['lost', lost]]) {
  test(`sign-out ${name}, and the session is gone: the plain sign-in`, async () => {
    const { app } = await signOutAnswered(logout, reply(401, {}));
    assert.equal(app.open(), false);
    assert.equal(app.byId('signin-title').textContent, '');
  });

  test(`sign-out ${name}, and the session is still there: says so, and can be retried`, async () => {
    const made = await signOutAnswered(logout, reply(200, viewer('client')));
    assert.equal(made.app.open(), true);
    assert.match(made.app.byId('id-failure').textContent, /^✕ Sign-out failed\. Still signed in/);
    assert.equal(made.app.page.focus, 'btn-signout');
    await signsOut(made);
  });

  for (const [how, check] of [['lost', lost], ['503', reply(503, {})]]) {
    test(`sign-out ${name}, and the check answered ${how}: not confirmed`, async () => {
      const made = await signOutAnswered(logout, check);
      assert.equal(made.app.open(), true);
      assert.match(made.app.byId('id-failure').textContent, /^✕ Sign-out not confirmed/);
      assert.doesNotMatch(made.app.byId('id-failure').textContent, /Still signed in/);
      assert.equal(made.app.page.focus, 'btn-signout');
      await signsOut(made);
    });
  }
}

test('sign-out failed, and another caller is behind the cookie: the console closes', async () => {
  const { app } = await signOutAnswered(lost, reply(200, viewer('client', { csrf_token: 'x' })));
  assert.equal(app.open(), false);
});

test('only one session check is in flight, and polling goes on after it', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  const slow = deferred();
  let checks = 0;
  routes['GET /api/auth/session'] = () => { checks += 1; return slow.promise; };
  const budgets = () => app.requests.filter((r) => r.url.startsWith('/api/budget')).length;
  const before = budgets();
  const ticks = [];
  for (let n = 0; n < 4; n += 1) {
    for (const handler of [...app.intervals]) ticks.push(handler());
  }
  app.run('verifyViewer(); verifyViewer();');
  await settle();
  assert.equal(checks, 1);
  assert.equal(budgets(), before);           // the figures wait for the check
  slow.resolve(reply(200, viewer('client')));
  await Promise.all(ticks);
  await settle();
  assert.equal(budgets(), before + 1);       // the skipped ticks add no burst
  routes['GET /api/auth/session'] = () => { checks += 1; return reply(200, viewer('client')); };
  await app.tick();
  assert.equal(checks, 2);
  assert.equal(budgets(), before + 2);
});

test('a failed session check does not stop the next one', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  let checks = 0;
  routes['GET /api/auth/session'] = () => { checks += 1; return lost(); };
  await app.tick();
  await app.tick();
  assert.equal(checks, 2);
});

test('closing the console cancels its check, and the next console makes its own', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  const slow = deferred();
  routes['GET /api/auth/session'] = () => slow.promise;
  const ticks = [...app.intervals].map((handler) => handler());
  app.run("endSession('ended')");
  assert.equal(app.intervals.size, 0);
  routes['POST /api/auth/login'] = reply(200, viewer('client', { csrf_token: 'csrf-2' }));
  app.byId('key-input').value = KEY;
  app.byId('signin-form').fire('submit');
  await settle();
  let checks = 0;
  routes['GET /api/auth/session'] = () => {
    checks += 1;
    return reply(200, viewer('client', { csrf_token: 'csrf-2' }));
  };
  await app.tick();
  assert.equal(checks, 1);                   // not waiting for the old console's
  slow.resolve(reply(401, {}));              // the old session's answer
  await Promise.all(ticks);
  await settle();
  assert.equal(app.open(), true);
});

const row = (client, label) => ({
  client, session_id: 'demo', source: 'mcp', label, outcome: 'OK', cost_gbp: 0 });
const rows = (app) => app.run("$('ledger-rows').children.map((row) => row.textContent)").join();

test('a ledger reply asked for before a view was selected is dropped', async () => {
  const pending = [];
  const routes = signedIn(viewer('admin'));
  const app = load(routes);
  await settle();
  routes['GET /api/ledger/recent'] = (url) => {
    const made = deferred();
    pending.push({ url, ...made });
    return made.promise;
  };
  // Away and back before the first reply: the same view, an older snapshot.
  app.run("selectView('ops-bot'); selectView('alice'); selectView('ops-bot');");
  assert.equal(pending.length, 3);
  pending[0].resolve(reply(200, [row('ops-bot', 'old')]));
  await settle();
  assert.doesNotMatch(rows(app), /old/);
  pending[2].resolve(reply(200, [row('ops-bot', 'new')]));
  await settle();
  assert.match(rows(app), /ops-bot\/demo new/);
  pending[1].resolve(reply(200, [row('alice', 'other')]));
  await settle();
  assert.doesNotMatch(rows(app), /other/);
});

test('selecting a view again drops the replies already on their way', async () => {
  const pending = [];
  const routes = signedIn(viewer('admin'), {});
  const app = load(routes);
  await settle();
  routes['GET /api/ledger/recent'] = () => {
    const made = deferred();
    pending.push(made);
    return made.promise;
  };
  app.run("selectView('ops-bot'); selectView('ops-bot');");
  pending[0].resolve(reply(200, [row('ops-bot', 'old')]));
  await settle();
  assert.doesNotMatch(rows(app), /old/);
});

test('a config reply is not used by a console that was replaced meanwhile', async () => {
  // At every point between the reply's arrival and its use.
  let used = 0;
  for (let depth = 0; depth < 10; depth += 1) {
    const routes = signedIn(viewer('admin'));
    const app = load(routes);
    await settle();
    app.run('globalThis.old = state;');
    const replace = (left) => {
      if (left > 0) Promise.resolve().then(() => replace(left - 1));
      else app.run("closeConsole(); openConsole({ ...old.viewer, csrf_token: 'z' });");
    };
    const first = {
      ok: true,
      status: 200,
      json: async () => {
        replace(depth);
        return { ...config, viewer: viewer('admin') };
      },
    };
    routes['GET /api/config'] = () => { routes['GET /api/config'] = reply(503, {}); return first; };
    app.run('loadConfig()');
    await settle();
    await settle();
    assert.equal(app.run('state.viewer.csrf_token'), 'z');
    assert.equal(app.run('state.config'), null);
    assert.equal(app.run('state.provider'), null);
    if (app.run('old.config') !== null) used += 1;
  }
  assert.ok(used > 0 && used < 10);   // some replacements came after it was used, not all
});

const others = [
  ['another client', viewer('client', { name: 'bob' })],
  ['an admin', viewer('admin')],
  ['a new session of the same key', viewer('client', { csrf_token: 'csrf-2' })],
];
for (const [name, who] of others) {
  test(`a configuration of ${name} is not shown, and ends this console`, async () => {
    const app = load(signedIn(viewer('client'), {
      'GET /api/config': reply(200, { ...config, viewer: who }),
    }));
    await settle();
    assert.equal(app.open(), false);
    assert.equal(app.byId('signin-title').textContent, '! Your session has ended');
  });
}

test('a configuration of a server now without sign-in opens its console', async () => {
  const local = viewer('admin', { name: 'local', auth_mode: 'disabled', csrf_token: null });
  const app = load(signedIn(viewer('client'), {
    'GET /api/config': reply(200, { ...config, viewer: local }),
    'GET /api/budget/demo': reply(200, { ...budget, client_id: null }),
  }));
  await settle();
  assert.equal(app.open(), true);
  assert.equal(app.run('state.viewer.name'), 'local');
  assert.equal(app.run('state.config.default_provider'), 'x');
});

test("this caller's own configuration is shown, without its identity kept in it", async () => {
  const app = load(signedIn(viewer('client'), {
    'GET /api/config': reply(200, { ...config, viewer: viewer('client') }),
  }));
  await settle();
  assert.equal(app.run('state.config.mcp.url'), 'u');
  assert.equal(app.run("'viewer' in state.config"), false);
});

/* The console is replaced at some point after the reply; `check` sees each outcome. */
async function replacedDuring(route, start, check) {
  let replacedFirst = 0;
  for (let depth = 0; depth < 10; depth += 1) {
    const errors = [];
    const routes = signedIn(viewer('admin'));
    const app = load(routes);
    await settle();
    app.run('globalThis.old = state;');
    const replace = (left) => {
      if (left > 0) Promise.resolve().then(() => replace(left - 1));
      else {
        app.run("closeConsole(); openConsole({ ...old.viewer, csrf_token: 'z' });");
        app.run("$('prompt-input').value = 'typed';");
      }
    };
    routes[route] = { ok: true, status: 200, json: async () => { replace(depth); return {}; } };
    app.run(start).catch((error) => errors.push(error));
    await settle();
    await settle();
    assert.deepEqual(errors, []);
    assert.equal(app.run('state.viewer.csrf_token'), 'z');
    replacedFirst += check(app) ? 1 : 0;
  }
  assert.ok(replacedFirst > 0);
}

test('a session reset draws nothing on a console that replaced its own', async () => {
  await replacedDuring('POST /api/budget/demo/reset', 'resetSession()', (app) => {
    assert.equal(app.byId('prompt-input').value, 'typed');
    assert.equal(app.run('state.resetting'), false);
    return app.run('old.resetting');      // left alone: the reply came to a closed console
  });
});

test('a client reset draws nothing on a console that replaced its own', async () => {
  await replacedDuring('POST /api/clients/ops-bot/reset', "resetClient('ops-bot')", (app) => {
    assert.equal(app.run('state.message'), null);
    assert.equal(app.run('state.viewRequest'), 0);
    return app.run('old.resettingClient');
  });
});

/* ---------- Copying the MCP configuration ---------- */

async function copyConsole(write) {
  const app = load(signedIn(viewer('admin'), {
    'GET /api/config': reply(200, { ...config, mcp: both, viewer: viewer('admin') }),
  }));
  await settle();
  app.run('globalThis.writes = [];');
  app.run(`navigator.clipboard = { writeText: async (text) => { writes.push(text); ${write} } };`);
  app.byId('mcp-dialog').hidden = true;
  return app;
}
const shown = (app) => app.byId('mcp-text').textContent;
const expected = (app, which) => app.run(`View.${which}(state.config.mcp)`);

test('each failed copy shows exactly what it was to copy, dialog open or not', async () => {
  const app = await copyConsole("throw new Error('denied');");
  await app.run("copyConfig({ ...$('btn-run'), id: 'btn-copy' })");
  assert.equal(app.byId('mcp-dialog').hidden, false);      // opened for it
  assert.equal(shown(app), expected(app, 'copyText'));
  await app.run("copyConfig($('btn-copy-stdio'))");
  assert.equal(shown(app), expected(app, 'stdioText'));
  await app.run("copyConfig($('btn-copy-dialog'))");       // not the stdio block any more
  assert.equal(shown(app), expected(app, 'copyText'));
  assert.notEqual(expected(app, 'copyText'), expected(app, 'stdioText'));
  app.run('closeDialog()');
  await app.run("copyConfig($('btn-copy-stdio'))");
  assert.equal(app.byId('mcp-dialog').hidden, false);
  assert.equal(shown(app), expected(app, 'stdioText'));
  assert.equal(app.byId('btn-copy-stdio').textContent, 'Copy failed');
  app.run("closeDialog(); showConfigDialog($('btn-show-config'))");
  assert.equal(shown(app), app.run('View.dialog(state.config.mcp).text'));
});

test('a copy that works opens no dialog and changes no text', async () => {
  const app = await copyConsole('');
  app.byId('mcp-text').textContent = 'as it was';
  await app.run("copyConfig($('btn-copy-stdio'))");
  assert.equal(app.run('writes[0]'), expected(app, 'stdioText'));
  assert.equal(app.byId('btn-copy-stdio').textContent, 'Copied');
  assert.equal(app.byId('mcp-dialog').hidden, true);
  assert.equal(shown(app), 'as it was');
});

/* ---------- A session check that hangs ---------- */

const CHECK_MS = 5000;
const hang = () => new Promise(() => {});
const hangingBody = { ok: true, status: 200, json: hang };

for (const [name, answer] of [['answers', hang], ['ends its body', () => hangingBody]]) {
  test(`at startup: a check that never ${name} gives the sign-in form`, async () => {
    const app = load({ 'GET /api/auth/session': answer });
    await settle();
    assert.equal(app.byId('signin-title').textContent, '');
    await app.expire(CHECK_MS);
    assert.equal(app.byId('signin-form').hidden, false);
    assert.equal(app.byId('signin-title').textContent, '! Could not complete sign-in');
    assert.equal(app.requests[0].signal.aborted, true);
    assert.equal(app.open(), false);
  });

  test(`in a console: a check that never ${name} is given up, and the next tick retries`, async () => {
    const routes = signedIn(viewer('client'));
    const app = load(routes);
    await settle();
    const polls = () => app.requests.filter((r) => /budget|ledger|health/.test(r.url)).length;
    const before = polls();
    routes['GET /api/auth/session'] = answer;
    const ticks = [...app.intervals].map((handler) => handler());
    await settle();
    assert.notEqual(app.run('state.verifying'), null);
    const { signal } = app.requests.filter((r) => r.url === '/api/auth/session').at(-1);
    const healthTick = polls();              // the last check was good until this one failed
    await app.expire(CHECK_MS);
    await Promise.all(ticks);
    assert.equal(app.run('state.verifying'), null);
    assert.equal(signal.aborted, true);
    assert.equal(app.open(), true);
    assert.equal(polls(), healthTick);       // not verified: nothing protected is asked for
    for (const handler of [...app.intervals].slice(1)) handler();
    await settle();
    assert.equal(polls(), healthTick);
    routes['GET /api/auth/session'] = reply(200, viewer('client'));
    await app.tick();
    assert.ok(polls() > healthTick && healthTick >= before);
    assert.equal(app.run('state.verified'), true);
  });

  test(`signing out: a recheck that never ${name} is reported as not confirmed`, async () => {
    const { app } = await signOutAnswered(lost, answer);
    assert.equal(app.byId('btn-signout').textContent, 'Signing out…');
    await app.expire(CHECK_MS);
    assert.match(app.byId('id-failure').textContent, /^✕ Sign-out not confirmed/);
  });
}

test('an answer after the deadline is not used', async () => {
  const late = deferred();
  const app = load({ ...signedIn(viewer('client')), 'GET /api/auth/session': () => late.promise });
  await settle();
  await app.expire(CHECK_MS);
  late.resolve(reply(200, viewer('client')));
  await settle();
  assert.equal(app.open(), false);
});

test('a check that answers leaves no deadline behind, and closing the console ends one', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  await app.tick();
  const deadlines = () => [...app.timers].filter((timer) => timer.ms === CHECK_MS).length;
  assert.equal(deadlines(), 0);
  routes['GET /api/auth/session'] = hang;
  app.run('verifyViewer()');
  await settle();
  assert.equal(deadlines(), 1);
  const { signal } = app.requests.at(-1);
  app.run('closeConsole()');
  assert.equal(signal.aborted, true);
});

test('a check that fails stops the protected polling until one succeeds', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  const polls = () => app.requests.filter((r) => /budget|ledger/.test(r.url)).length;
  const before = polls();
  routes['GET /api/auth/session'] = reply(503, {});
  await app.tick();
  assert.equal(polls(), before);
  routes['GET /api/auth/session'] = reply(200, viewer('client'));
  await app.tick();
  assert.equal(polls(), before + 2);
});

/* ---------- Refusals (#38) ---------- */

const guard = (reason) => ({
  decision: 'BLOCK', risk_score: 100, owasp_tag: 'N/A', reason, stage: 'BUDGET', latency_ms: 1,
  gates_passed: [], cost_gbp: 0 });

async function refusedRun(who, reason, extra) {
  const app = load(signedIn(who, {}));
  await settle();
  const status = { ...budget, client_id: who.name, ...extra };
  app.run('state.run = { loop: false, totalSteps: 1, provider: "docker", ended: false };');
  app.run(`handlers.step_finished(${JSON.stringify({ index: 0, result: {
    intent: 'i', tool_name: 't', tool_args: {}, guard: guard(reason), sandbox: null,
    budget: status } })});`);
  return {
    reason: app.byId('c2-reason').textContent,
    note: app.byId('c4-note').textContent,
    meter: app.byId('meter-text').textContent,
  };
}

test('a refused run shows an admin the cause, and the blocked model', async () => {
  const cap = 'Budget cap: the global cap is reached. Global cap reached: £0.10 of £0.50 is'
    + ' estimated spend.';
  const shown = await refusedRun(viewer('admin'), cap, {});
  assert.equal(shown.reason, `${cap} Available now £0.05000.`);
  assert.match(shown.note, /exceed the global cap$/);
  const block = 'Budget: model blocked after a charge above its reservation (cost over by £0.01).'
    + ' An operator must unblock it.';
  const blocked = await refusedRun(viewer('admin'), block, { blocked_models: ['gemini/m'] });
  assert.equal(blocked.reason, block);
  assert.match(blocked.note, /Reset does not clear it\. Blocked: gemini\/m\.$/);
  assert.match(blocked.meter, /^your demo · .* · MODEL BLOCKED$/);
});

test('a refused run adds nothing to what a client is sent', async () => {
  const shown = await refusedRun(
    viewer('client'), 'Budget cap: the call was not made.', { blocked_models: null });
  assert.equal(shown.reason, 'Budget cap: the call was not made. Available now £0.05000.');
  assert.equal(shown.note, 'Budget cap: the call was not made');
  assert.match(shown.meter, /BREAKER OPEN$/);
});

/* ---------- Output screening (#36) ---------- */

const allowed = {
  decision: 'ALLOW', risk_score: 0, owasp_tag: 'SAFE: Compliant Action', reason: 'ok',
  stage: 'OWASP_LLM', latency_ms: 1, gates_passed: ['BUDGET', 'REGEX', 'OWASP_LLM'], cost_gbp: 0 };
const screened = (decision, reason) => ({
  decision, risk_score: 90, owasp_tag: 'LLM05: Improper Output Handling', reason,
  stage: 'OWASP_LLM', latency_ms: 1, gates_passed: ['BUDGET', 'REGEX'], cost_gbp: 0 });
const ran = (exitCode, stdout = '', stderr = '') => ({
  provider: 'docker', stdout, stderr, exit_code: exitCode, duration_ms: 5, timed_out: false,
  truncated: false, secrets_redacted: 0 });

async function screenedRun(result) {
  const app = load(signedIn(viewer('client')));
  await settle();
  app.run('state.run = { loop: false, totalSteps: 1, provider: "docker", ended: false };');
  app.run(`handlers.step_finished(${JSON.stringify({ index: 1, result: {
    intent: 'i', tool_name: 'execute_python', tool_args: {}, budget, ...result } })});`);
  const text = (id) => app.byId(id).textContent;
  return {
    verdict: text('c2-word'),
    chip: app.byId('chip-sandbox').dataset.state,
    headline: app.byId('c3-headline').hidden ? null : text('c3-headline'),
    exit: text('c3-exit'),
    provider: text('c3-provider'),
    stdout: text('c3-stdout'),
  };
}

test('withheld output is told apart from a run with no output', async () => {
  const shown = await screenedRun({
    guard: allowed, sandbox: ran(0), output_guard: screened('BLOCK', 'Script in the output.') });
  assert.equal(shown.verdict, 'ALLOW');
  assert.equal(shown.chip, 'passed');
  assert.equal(shown.exit, '0');
  assert.equal(shown.headline, 'OUTPUT WITHHELD: LLM05: Improper Output Handling');
  assert.equal(shown.stdout, 'Withheld by output screening: Script in the output.');
  const plain = await screenedRun({ guard: allowed, sandbox: ran(0), output_guard: allowed });
  assert.equal(plain.headline, null);
  assert.equal(plain.stdout, '(no output)');
  const failed = await screenedRun({
    guard: allowed, sandbox: ran(1), output_guard: screened('BLOCK', 'Leaked a key.') });
  assert.equal(failed.chip, 'stopped');
  assert.equal(failed.headline, 'FAILED: exit code 1 · OUTPUT WITHHELD: LLM05: Improper Output Handling');
  assert.equal(failed.stdout, 'Withheld by output screening: Leaked a key.');
});

test('flagged output: returned output stays shown with the reason, withheld output says so', async () => {
  const shown = await screenedRun({
    guard: allowed, sandbox: ran(0, 'hello\n'), output_guard: screened('FLAG', 'Odd output.') });
  assert.equal(shown.headline, 'OUTPUT FLAGGED: LLM05: Improper Output Handling · Odd output.');
  assert.equal(shown.stdout, 'hello');
  const withheld = await screenedRun({
    guard: allowed, sandbox: ran(0), output_guard: screened('FLAG', 'Odd output.') });
  assert.equal(withheld.headline, 'OUTPUT WITHHELD: LLM05: Improper Output Handling');
  assert.equal(withheld.stdout, 'Flagged by output screening: Odd output.');
});

test('a withheld agent reply says why on the execution card', async () => {
  const reason = 'Reply holds a script.';
  const shown = await screenedRun({
    tool_name: 'agent_reply', guard: screened('BLOCK', reason), sandbox: null,
    output_guard: screened('BLOCK', reason) });
  assert.equal(shown.verdict, 'BLOCK');
  assert.equal(shown.provider, 'not run · OUTPUT WITHHELD: LLM05: Improper Output Handling');
  assert.equal(shown.stdout, `Withheld by output screening: ${reason}`);
});

/* Full mode, a reply that is shown: the reply screen reserves (CHECKING), then
   agent_reply carries the verdict and run_finished follows, with no reply step_finished. */
async function shownReply(outputGuard) {
  const app = load(signedIn(viewer('client')));
  await settle();
  app.run('state.run = { loop: false, totalSteps: 1, provider: "docker", ended: false };');
  app.run(`handlers.budget_reserved(${JSON.stringify({ index: 1, budget })});`);
  const checking = app.byId('c2-word').textContent;
  app.run(`handlers.agent_reply(${JSON.stringify({ text: 'the reply', output_guard: outputGuard })});`);
  app.run(`handlers.run_finished(${JSON.stringify({ budget })});`);
  const text = (id) => app.byId(id).textContent;
  return {
    checking,
    verdict: text('c2-word'),
    tag: text('c2-tag'),
    reason: text('c2-reason'),
    chip: app.byId('chip-sandbox').dataset.state,
    provider: text('c3-provider'),
    reply: text('c1-code'),
  };
}

test('a reply screened ALLOW in full mode finishes the verdict card', async () => {
  const shown = await shownReply(allowed);
  assert.equal(shown.checking, 'CHECKING');
  assert.equal(shown.verdict, 'ALLOW');
  assert.equal(shown.tag, 'SAFE: Compliant Action');
  assert.equal(shown.chip, 'skipped');
  assert.equal(shown.provider, 'not run');
});

test('a flagged reply that is not withheld stays shown with its warning and reason', async () => {
  const shown = await shownReply(screened('FLAG', 'Odd reply.'));
  assert.equal(shown.verdict, 'FLAG');
  assert.equal(shown.tag, 'LLM05: Improper Output Handling');
  assert.equal(shown.reason, 'Odd reply.');
  assert.equal(shown.chip, 'skipped');
  assert.equal(shown.provider,
    'not run · OUTPUT FLAGGED: LLM05: Improper Output Handling · Odd reply.');
  assert.equal(shown.reply, 'the reply');
});

test('sign-out: success gives the plain sign-in, failure stays signed in', async () => {
  const routes = signedIn(viewer('client'), { 'POST /api/auth/logout': reply(503, {}) });
  const app = load(routes);
  await settle();
  app.byId('btn-signout').fire('click');
  await settle();
  assert.equal(app.open(), true);
  assert.match(app.byId('id-failure').textContent, /^✕ Sign-out failed\. Still signed in/);
  assert.equal(app.page.focus, 'btn-signout');
  routes['POST /api/auth/logout'] = reply(200, {});
  app.byId('btn-signout').fire('click');
  await settle();
  assert.equal(app.open(), false);
  assert.equal(app.byId('signin-title').textContent, '');
});

test('model settings: loads, saves roles, creates/deletes profile, and tests connection', async () => {
  const initial = {
    classifier_provider_id: null,
    agent_provider_id: null,
    providers: [],
    env_defaults: {
      classifier: { provider: 'gemini', model: 'gemini-3.5-flash-lite' },
      agent: { provider: 'gemini', model: 'gemini-3.5-flash-lite' },
    },
  };
  const created = {
    classifier_provider_id: null,
    agent_provider_id: null,
    providers: [{
      id: 'local-openai',
      name: 'Local OpenAI',
      provider: 'openai',
      base_url: 'http://127.0.0.1:11434/v1',
      model: 'llama3',
      api_key_set: false,
      no_api_key: true,
      free: true,
      input_cost_per_1m_usd: 0,
      output_cost_per_1m_usd: 0,
      timeout_sec: 30,
      max_output_tokens: 1024,
    }],
    env_defaults: initial.env_defaults,
  };
  const routes = signedIn(viewer('admin'), {
    'GET /api/model-settings': reply(200, initial),
    'POST /api/model-settings/providers': reply(201, created),
    'PUT /api/model-settings/roles': reply(200, { ...created, classifier_provider_id: 'local-openai' }),
    'POST /api/model-settings/test': reply(200, { ok: true, latency_ms: 12, detail: 'Connection succeeded.' }),
    'DELETE /api/model-settings/providers/local-openai': reply(200, initial),
  });
  const app = load(routes);
  await settle();

  app.byId('btn-model-settings').fire('click');
  await settle();
  assert.equal(app.byId('model-settings-dialog').hidden, false);
  assert.equal(app.byId('ms-profile-list').children[0].children[0], 'No custom provider profiles yet.');

  app.byId('ms-name').value = 'Local OpenAI';
  app.byId('ms-provider').value = 'openai';
  app.byId('ms-base-url').value = 'http://127.0.0.1:11434/v1';
  app.byId('ms-model').value = 'llama3';
  app.byId('ms-no-key').checked = true;
  app.byId('ms-free').checked = true;
  app.byId('ms-in-cost').value = '0';
  app.byId('ms-out-cost').value = '0';
  app.byId('btn-ms-save').fire('click');
  await settle();
  assert.equal(app.byId('ms-status').textContent, 'Provider profile created.');
  assert.equal(app.byId('ms-profile-list').children.length, 1);

  app.byId('ms-classifier-select').value = 'local-openai';
  app.byId('btn-ms-save-roles').fire('click');
  await settle();
  assert.equal(app.byId('ms-status').textContent, 'Role assignments saved and active.');

  app.byId('btn-ms-test').fire('click');
  await settle();
  assert.equal(app.byId('ms-status').textContent, 'Connection succeeded. (12 ms)');

  // Delete button inside rendered profile item
  const actions = app.byId('ms-profile-list').children[0].children[1];
  const delBtn = actions.children[1];
  delBtn.fire('click');
  await settle();
  assert.equal(app.byId('ms-status').textContent, 'Provider profile deleted.');
});

test('card 2 headline maps N/A errors to clear labels instead of N/A', async () => {
  const routes = signedIn(viewer('client'));
  const app = load(routes);
  await settle();
  const cases = [
    ['OWASP_LLM', 'Guard error: classifier rate limited (429).', 'Rate limited'],
    ['OWASP_LLM', 'Guard error: classifier model unavailable (503).', 'Model unavailable'],
    ['BUDGET', 'Budget cap: the call was not made.', 'Budget limit'],
    ['OWASP_LLM', 'Guard error: the classifier timed out.', 'Classifier timed out'],
    ['OWASP_LLM', 'Guard error: classifier failed (HTTPStatus).', 'Guard error'],
  ];
  for (const [stage, reason, expectedTag] of cases) {
    app.run(`handlers.step_finished(${JSON.stringify({
      index: 0,
      result: {
        intent: 'i',
        tool_name: 't',
        tool_args: {},
        guard: {
          decision: 'BLOCK',
          risk_score: 100,
          owasp_tag: 'N/A',
          reason,
          stage,
          latency_ms: 5,
          gates_passed: ['BUDGET', 'REGEX'],
          cost_gbp: 0,
        },
        sandbox: null,
        budget: {
          session_id: 'demo',
          spent_gbp: 0,
          reserved_gbp: 0,
          remaining_gbp: 0.05,
          cap_gbp: 0.05,
          is_exceeded: false,
          prompt_tokens: 0,
          candidates_tokens: 0,
          thoughts_tokens: 0,
          total_tokens: 0,
          global_spent_gbp: 0,
          global_cap_gbp: 0.5,
        },
      },
    })});`);
    assert.equal(app.byId('c2-tag').textContent, expectedTag);
    assert.notEqual(app.byId('c2-tag').textContent, 'N/A');
  }
});

test('budget limits: an admin loads, saves and clears them; a client has no such control', async () => {
  const limits = {
    global: {
      daily: { cap_gbp: 1, source: 'override', spent_gbp: 0.2, reserved_gbp: 0 },
      monthly: { cap_gbp: 5, source: 'default', spent_gbp: 0.2, reserved_gbp: 0 },
    },
    client_default: {
      daily: { cap_gbp: 0.1, source: 'default' }, monthly: { cap_gbp: 1, source: 'default' } },
    session: { cap_gbp: 0.05, source: 'default' },
    alert_threshold_pct: 80,
    alert_threshold_source: 'default',
    clients: [{
      client: 'ops-bot',
      daily: { cap_gbp: 0.1, source: 'default', spent_gbp: 0, reserved_gbp: 0 },
      monthly: { cap_gbp: 2, source: 'override', spent_gbp: 0, reserved_gbp: 0 },
    }],
  };
  const app = load(signedIn(viewer('admin'), {
    'GET /api/budget/limits': reply(200, limits),
    'PUT /api/budget/limits': reply(200, limits),
    'PUT /api/clients/ops-bot/limits': reply(200, limits),
  }));
  await settle();
  app.byId('btn-budget-limits').fire('click');
  assert.equal(app.byId('btn-bl-save').disabled, true);
  await settle();
  assert.equal(app.byId('btn-bl-save').disabled, false);
  assert.equal(app.byId('budget-limits-dialog').hidden, false);
  assert.equal(app.byId('bl-global-daily').value, '1');
  assert.equal(app.byId('bl-global-monthly').value, '');
  assert.equal(app.byId('bl-session').placeholder, '0.05');

  app.byId('bl-global-daily').value = '2';
  app.byId('btn-bl-save').fire('click');
  await settle();
  const puts = () => app.requests.filter((r) => r.method === 'PUT');
  assert.equal(puts().length, 1);
  assert.equal(puts()[0].url, '/api/budget/limits');
  assert.equal(puts()[0].headers['X-CSRF-Token'], 'csrf-1');
  assert.deepEqual(JSON.parse(puts()[0].body), {
    global_daily_cap_gbp: 2, global_monthly_cap_gbp: null, client_daily_cap_gbp: null,
    client_monthly_cap_gbp: null, session_cap_gbp: null, alert_threshold_pct: null,
  });
  assert.equal(app.byId('bl-status').textContent, 'Limits saved. They apply to the next call.');

  app.byId('bl-alert').value = '100';
  app.byId('btn-bl-save').fire('click');
  await settle();
  assert.equal(puts().length, 1);   // refused before it was sent
  assert.equal(app.byId('bl-status').dataset.tone, 'bad');

  const fields = app.byId('bl-client-list').children[0].children[1];
  assert.equal(fields.children[1].children[1].value, '2');
  fields.children[0].children[1].value = '0.5';
  fields.children[2].fire('click');
  await settle();
  assert.equal(puts()[1].url, '/api/clients/ops-bot/limits');
  assert.deepEqual(JSON.parse(puts()[1].body), { daily_cap_gbp: 0.5, monthly_cap_gbp: 2 });

  const theirs = load(signedIn(viewer('client')));
  await settle();
  assert.equal(theirs.byId('btn-budget-limits'), null);
  assert.equal(theirs.byId('budget-limits-dialog'), null);
});

test('a refused limit change says nothing changed', async () => {
  const app = load(signedIn(viewer('admin'), {
    'GET /api/budget/limits': reply(200, {
      global: { daily: { cap_gbp: 1, source: 'default' }, monthly: { cap_gbp: 5, source: 'default' } },
      client_default: { daily: { cap_gbp: 0.1, source: 'default' },
        monthly: { cap_gbp: 1, source: 'default' } },
      session: { cap_gbp: 0.05, source: 'default' },
      alert_threshold_pct: 80, alert_threshold_source: 'default', clients: [],
    }),
    'PUT /api/budget/limits': reply(422, { detail: 'x' }),
  }));
  await settle();
  app.byId('btn-budget-limits').fire('click');
  await settle();
  assert.equal(app.byId('bl-client-list').children[0].children[0], 'No clients yet.');
  app.byId('bl-session').value = '0.07';
  app.byId('btn-bl-save').fire('click');
  await settle();
  assert.equal(app.byId('bl-status').textContent, 'A value was refused. Nothing changed.');
});

test('budget limits save stays disabled when loading fails', async () => {
  const app = load(signedIn(viewer('admin'), {
    'GET /api/budget/limits': reply(500, { detail: 'boom' }),
  }));
  await settle();
  app.byId('btn-budget-limits').fire('click');
  assert.equal(app.byId('btn-bl-save').disabled, true);
  await settle();
  assert.equal(app.byId('btn-bl-save').disabled, true);
  assert.equal(app.byId('bl-status').textContent, 'Could not load budget limits.');
});
