/*
 * AgentGuard console (PLAN.md sections 5 and 9, design handoff).
 * Everything that comes from the model, the sandbox, the ledger or the server
 * is written with textContent. No markup is ever built from strings.
 *
 * The console exists only while a caller is identified: it is cloned from a
 * template then, and removed with all its data when the session ends. Keys are
 * never kept: not in this script's state, storage or the URL.
 */
'use strict';

const HOME_SESSION = 'demo';
const PROVIDER_NAMES = { docker: 'Docker', cloudrun: 'Cloud Run' };
const GATES = { budget: 'BUDGET', regex: 'REGEX', owasp: 'OWASP_LLM' };
const CHIP_NAMES = { budget: 'Budget', regex: 'Regex', owasp: 'OWASP', sandbox: 'Sandbox' };

const TEXT = {
  idleIntent: 'No request yet.',
  mcpIntent: 'No web request. MCP calls appear in the ledger.',
  idleReason: 'Every action passes Budget, Regex and OWASP gates before it can execute.',
  noOutput: 'No output yet.',
  waiting: 'Waiting for the verdict…',
  notRun: 'Not run. Only an ALLOW verdict reaches the sandbox.',
  noTool: 'No tool was proposed, so nothing ran.',
  failedReason: 'No verdict. Treat as not executed. Check the server and run again.',
};

const $ = (id) => document.getElementById(id);
const View = globalThis.AccessView;
// Also the projector: 1920x1080, identity bar included.
const wideLayout = window.matchMedia('(min-width: 1900px) and (min-height: 1060px)');
const SUCCESS_MS = 8000;
const SESSION_CHECK_MS = 5000;

/* All of one signed-in console. null while nobody is identified. */
let state = null;

function newState(viewer) {
  return {
    viewer,                  // {name, role, auth_mode, csrf_token}
    abort: new AbortController(),
    timers: [],
    session: HOME_SESSION,
    config: null,
    provider: null,          // null until the config or the user chooses one
    providerHealth: null,    // null until /health answers
    presetId: null,
    running: false,
    resetting: false,
    hasRun: false,           // a web request is on screen
    refused: false,          // card 2 shows a budget refusal
    breaker: null,           // why the latest step was refused on budget: View.refusalCause
    budget: null,            // of the session on screen
    ownBudget: null,         // the latest own budget: carries the allowance
    allowanceState: 'unknown',
    verifying: null,         // the session check in flight
    verified: true,          // the last check found the same caller
    budgetVersion: 0,        // bumps whenever newer budget data is shown
    ledger: [],
    ledgerRequest: 0,
    ledgerShown: 0,
    pendingRow: null,        // console-only row: {session, label} or {session, failed}
    idleIntent: null,        // card 1 text of the current idle state
    shownSandbox: null,      // the sandbox result on card 3
    run: null,
    view: View.ALL_CLIENTS,  // whose ledger and allowance an admin looks at
    viewBudget: null,        // of the selected client
    viewOld: false,          // viewBudget may no longer be true
    viewRequest: 0,
    clients: null,           // names for the selector
    clientsFailed: false,
    resettingClient: false,
    signingOut: false,
    message: null,           // {ok, text, origin}: a result in the identity bar
    messageTimer: null,
    dialog: null,            // {element, origin}
  };
}

/* ---------- Formatting ---------- */

const { isNumber, money, globalCap } = View;
// Preset text shows its cap to 4 places, as the server writes it.
const presetCap = (value) => (isNumber(value) ? `£${value.toFixed(4)}` : '£—');
const count = (value) => (isNumber(value) ? value.toLocaleString('en-GB') : '—');

const providerName = (id) => PROVIDER_NAMES[id] ?? id;
const selectedProvider = () => state.provider ?? 'docker';

/* ---------- Requests ---------- */

class HttpError extends Error {
  constructor(status, url) {
    super(`HTTP ${status} from ${url}`);
    this.status = status;
  }
}

/* An answer for a console that is gone. Callers check `mine !== state`. */
const gone = () => new DOMException('The session ended', 'AbortError');

/* Every request of the signed-in console. 401 ends it. */
async function request(url, options = {}) {
  const mine = state;
  const unsafe = options.method && options.method !== 'GET';
  const response = await fetch(url, {
    cache: 'no-store',
    credentials: 'same-origin',
    signal: mine.abort.signal,
    ...options,
    headers: {
      ...options.headers,
      ...(unsafe ? View.unsafeHeaders(mine.viewer.csrf_token) : {}),
    },
  });
  if (mine !== state) throw gone();
  if (response.status === 401) {
    endSession('ended');
    throw gone();
  }
  return response;
}

async function getJson(url, options) {
  const mine = state;
  const response = await request(url, options);
  if (!response.ok) throw new HttpError(response.status, url);
  const data = await response.json();
  if (mine !== state) throw gone();
  return data;
}

/* A session request has this long to answer, its body included: a connection can
   stop without closing. `outer` also ends it. */
async function withDeadline(work, outer) {
  const abort = new AbortController();
  const end = () => abort.abort();
  outer?.addEventListener('abort', end);
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error('The session check timed out'));
      abort.abort();
    }, SESSION_CHECK_MS);
  });
  try {
    return await Promise.race([work(abort.signal), late]);
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener('abort', end);
  }
}

/* Who the server says this console's cookie is. */
const getViewer = () => withDeadline(
  (signal) => getJson('/api/auth/session', { signal }), state.abort.signal);

/* The cookie is shared by every tab, so another sign-in can replace it. Data of
   a different caller is never shown under this one's name. False: not the same
   caller, and this console is gone. */
function keepViewer(viewer) {
  if (View.sameViewer(viewer, state.viewer)) return true;
  if (View.isDisabled(viewer)) openConsole(viewer);
  else endSession('ended');
  return false;
}

/* Sets `verified`: is this console's caller known to be unchanged? */
async function checkViewer() {
  const mine = state;
  try {
    const viewer = await getViewer();
    if (mine !== state) return;
    mine.verified = keepViewer(viewer);
  } catch (error) {
    if (mine !== state) return;
    mine.verified = false;
    console.error('Session check failed:', error);
  }
}

/* One check at a time for each console. */
function verifyViewer() {
  const mine = state;
  mine.verifying ??= checkViewer().finally(() => { mine.verifying = null; });
  return mine.verifying;
}

/* ---------- Provider pill ---------- */

function renderProviders() {
  const pill = $('provider-pill');
  const ids = state.config?.providers ?? Object.keys(PROVIDER_NAMES);
  ids.forEach((id, index) => {
    let button = pill.children[index];
    if (!button || button.dataset.provider !== id) {
      button = document.createElement('button');
      button.type = 'button';
      button.className = 'segment';
      button.dataset.provider = id;
      button.append(document.createElement('img'), document.createElement('span'));
      button.addEventListener('click', () => selectProvider(id));
      pill.insertBefore(button, pill.children[index] ?? null);
    }
    const selected = id === selectedProvider();
    let health = null;
    if (selected) {
      health = state.providerHealth === null ? 'checking'
        : state.providerHealth[id] === true ? 'online' : 'offline';
    }
    button.setAttribute('aria-pressed', String(selected));
    if (health) button.dataset.health = health;
    else delete button.dataset.health;

    const [icon, label] = button.children;
    icon.alt = '';
    icon.hidden = health !== 'online' && health !== 'offline';
    if (!icon.hidden) icon.src = `/static/icons/pill-${health}.svg`;
    label.textContent = health ? `${providerName(id)} · ${health}` : providerName(id);
  });
  while (pill.children.length > ids.length) pill.lastElementChild.remove();
}

function selectProvider(id) {
  state.provider = id;
  renderProviders();
  if (!state.hasRun && !state.running) $('c3-provider').textContent = id;
  checkHealth();
}

async function checkHealth() {
  const mine = state;
  try {
    const data = await getJson('/health');
    if (mine !== state) return;
    mine.providerHealth = data.providers ?? {};
  } catch {
    if (mine !== state) return;
    mine.providerHealth = {};
  }
  renderProviders();
}

/* ---------- Budget: header meter and card 4 ---------- */

function showBudget(budget) {
  if (!budget || budget.session_id !== state.session) return;
  // Another tab may have replaced the cookie since the last session check.
  const { viewer } = state;
  if (budget.client_id && budget.client_id !== viewer.name) {
    verifyViewer();
    return;
  }
  state.budget = budget;
  state.ownBudget = budget;
  state.budgetVersion += 1;
  renderBudget();
  renderAccessBar();
}

function renderBudget() {
  const budget = state.budget?.session_id === state.session ? state.budget : null;
  const { breaker, viewer } = state;
  const name = View.headerSession(viewer, state.session);

  $('meter').classList.toggle('breaker', breaker !== null);
  $('meter-text').textContent = budget
    ? `${name} · ${money(budget.spent_gbp)} / ${money(budget.cap_gbp)}`
      + (breaker ? ` · ${View.breakerWord(breaker)}` : '')
    : `${name} · loading budget…`;

  const bar = $('meter-bar');
  const spent = budget?.spent_gbp ?? 0;
  const percent = budget && budget.cap_gbp > 0 ? (spent / budget.cap_gbp) * 100
    : spent > 0 ? 100 : 0;
  bar.style.width = `${Math.min(percent, 100)}%`;
  bar.style.minWidth = spent > 0 ? '6px' : '0';
  // The bar is the session's: any other cause turns only the text red.
  bar.classList.toggle('red', breaker === 'session');
  bar.classList.toggle('amber', breaker !== 'session' && percent >= 15);

  $('meter-detail').textContent = View.headerDetail(viewer, budget);
  $('c4-line').textContent = View.cardLine(viewer, budget);

  $('c4-session').textContent = `session ${state.session}`;
  $('c4-spent').textContent = budget ? money(budget.spent_gbp) : '—';
  $('c4-reserved').textContent = budget ? money(budget.reserved_gbp) : '—';
  $('c4-available').textContent = budget ? View.available(budget) : '—';
  $('c4-cap').textContent = budget ? money(budget.cap_gbp) : '—';
  $('c4-prompt').textContent = count(budget?.prompt_tokens);
  $('c4-candidates').textContent = count(budget?.candidates_tokens);
  $('c4-thoughts').textContent = count(budget?.thoughts_tokens);
  $('c4-total').textContent = count(budget?.total_tokens);

  const alertBox = $('c4-alert');
  alertBox.textContent = View.alertLine(budget);
  alertBox.hidden = !alertBox.textContent;

  const { text, alert } = View.cardNote(breaker, budget);
  const note = $('c4-note');
  note.classList.toggle('alert-text', alert);
  $('card-4').classList.toggle('alert', alert);
  note.textContent = text;
  fitCard('card-4', true);
}

/* A long budget refusal or block note makes room by dropping what is shown
   elsewhere too. Measured, so that a card whose text fits is left alone. */
function fitCard(id, wanted) {
  const card = $(id);
  const body = card.querySelector('.card-body');
  card.classList.remove('dense', 'denser');
  for (const name of wanted ? ['dense', 'denser'] : []) {
    if (!(body.scrollHeight > body.clientHeight + 1)) return;
    card.classList.add(name);
  }
}

/* Always the caller's own session: the view selector never changes it. */
async function pollBudget() {
  const mine = state;
  const session = mine.session;
  const version = mine.budgetVersion;
  try {
    const budget = await getJson(`/api/budget/${encodeURIComponent(session)}`);
    if (mine !== state) return;
    // Drop answers that were overtaken by a run event or a session change.
    if (version === mine.budgetVersion) showBudget(budget);
  } catch (error) {
    if (mine === state) console.error('Budget poll failed:', error);
  }
}

/* The selected client's allowance. */
async function pollViewBudget() {
  const mine = state;
  const view = mine.view;
  if (view === View.ALL_CLIENTS) return;
  const number = ++mine.viewRequest;
  try {
    const budget = await getJson(
      `/api/budget/${HOME_SESSION}?client=${encodeURIComponent(view)}`);
    if (mine !== state || number !== mine.viewRequest || view !== mine.view) return;
    mine.viewBudget = budget;
    mine.viewOld = false;
  } catch (error) {
    if (mine !== state || number !== mine.viewRequest) return;
    console.error('Allowance poll failed:', error);
    mine.viewOld = true;
  }
  renderAccessBar();
}

/* ---------- Ledger ---------- */

function ledgerLine(source, parts) {
  const wide = wideLayout.matches;
  const lead = wide || source !== 'web' ? `${source} ` : '';
  return lead + parts.join(wide ? '  ' : ' ');
}

function renderLedger() {
  const { viewer, view } = state;
  const lines = state.ledger.map((entry) => ledgerLine(entry.source, [
    View.ledgerSession(viewer, entry.client, entry.session_id),
    entry.label, entry.outcome, money(entry.cost_gbp),
  ]));
  // The pending row is the caller's own: not shown in another client's view.
  const pending = view === View.ALL_CLIENTS || view === viewer.name ? state.pendingRow : null;
  if (pending) {
    const session = View.ledgerSession(viewer, viewer.name, pending.session);
    lines.push(ledgerLine('web', pending.failed
      ? [session, 'request failed']
      : [session, pending.label, 'checking…']));
  }
  $('ledger-title').textContent = View.ledgerTitle(viewer, view);
  if (lines.length === 0) lines.push('No activity yet.');

  const box = $('ledger-rows');
  const key = lines.join('\n');
  if (box.dataset.key === key) return;   // keep the reader's scroll position
  box.dataset.key = key;
  box.replaceChildren(...lines.map((line) => {
    const row = document.createElement('div');
    row.className = 'ledger-row';
    row.textContent = line;
    return row;
  }));
  box.scrollTop = box.scrollHeight;
}

async function pollLedger() {
  const mine = state;
  const view = mine.view;
  const number = ++mine.ledgerRequest;
  const filter = view === View.ALL_CLIENTS ? '' : `&client=${encodeURIComponent(view)}`;
  try {
    const entries = await getJson(`/api/ledger/recent?limit=50${filter}`);
    if (mine !== state || number < mine.ledgerShown || view !== mine.view) return;
    if (View.isClient(mine.viewer)
        && entries.some((entry) => entry.client !== mine.viewer.name)) {
      verifyViewer();
      return;
    }
    mine.ledgerShown = number;
    mine.ledger = entries;
    renderLedger();
    if (!mine.hasRun && !mine.running && mine.idleIntent === TEXT.idleIntent) {
      $('c1-intent').textContent = entries.at(-1)?.source === 'mcp'
        ? TEXT.mcpIntent : TEXT.idleIntent;
    }
  } catch (error) {
    if (mine === state) console.error('Ledger poll failed:', error);
  }
}

/* ---------- Card 1: agent intent ---------- */

function setIntent({ tool, intent, label, text }) {
  $('c1-tool').textContent = tool;
  $('c1-intent').textContent = intent;
  $('c1-label').textContent = label;
  $('c1-label').dataset.base = label;
  const code = $('c1-code');
  code.textContent = text;
  code.scrollTop = 0;
  fitOutputs();
}

function showAction(tool, intent, args) {
  const values = args ?? {};
  let label = 'Arguments';
  let text = Object.keys(values).length ? JSON.stringify(values, null, 2) : '–';
  if (tool === 'execute_python' && typeof values.code === 'string') {
    label = 'Code';
    text = values.code;
  } else if (tool === 'agent_prompt' && typeof values.prompt === 'string') {
    label = 'Prompt';
    text = values.prompt;
  }
  setIntent({ tool, intent, label, text });
}

/* ---------- Card 2: verdict and stage chips ---------- */

function setVerdict(kind, word, tag, risk, reason) {
  $('c2-badge').dataset.verdict = kind;
  $('c2-icon').src = `/static/icons/verdict-${kind}.svg`;
  $('c2-word').textContent = word;
  $('c2-tag').textContent = tag;
  $('c2-risk').textContent = risk;
  $('c2-reason').textContent = reason;
  $('card-2').classList.toggle('alert', kind === 'block' || kind === 'failed');
  $('card-2').querySelector('.card-body').scrollTop = 0;
  state.refused = false;
  fitCard('card-2', false);
}

function setChip(name, chipState) {
  const chip = $(`chip-${name}`);
  const word = chipState[0].toUpperCase() + chipState.slice(1);
  chip.dataset.state = chipState;
  chip.querySelector('img').src = `/static/icons/chip-${chipState}.svg`;
  chip.title = `${CHIP_NAMES[name]}: ${word}`;
  chip.setAttribute('aria-label', chip.title);
}

function setAllChips(chipState) {
  Object.keys(CHIP_NAMES).forEach((name) => setChip(name, chipState));
}

function guardHeadline(guard) {
  if (guard.owasp_tag && guard.owasp_tag !== 'N/A') return guard.owasp_tag;
  if (guard.stage === 'BUDGET') return 'Budget limit';
  const reason = guard.reason ?? '';
  if (/rate limited/i.test(reason)) return 'Rate limited';
  if (/model unavailable/i.test(reason)) return 'Model unavailable';
  if (/timed out/i.test(reason)) return 'Classifier timed out';
  return 'Guard error';
}

function showGuard(guard, sandbox, sandboxPending, budget) {
  const decision = guard.decision;
  const latency = `${count(guard.latency_ms)} ms · ${guard.stage}`;
  const risk = guard.owasp_tag === 'N/A'
    ? `Risk not assessed · ${latency}`
    : `Risk ${guard.risk_score} / 100 · ${latency}`;
  const kind = decision === 'ALLOW' ? 'allow' : decision === 'FLAG' ? 'flag' : 'block';
  const refused = decision !== 'ALLOW' && guard.stage === 'BUDGET';
  const reason = refused ? View.refusalReason(guard.reason, budget) : guard.reason;
  setVerdict(kind, decision, guardHeadline(guard), risk, reason);
  state.refused = refused;

  const passed = guard.gates_passed ?? [];
  for (const [name, gate] of Object.entries(GATES)) {
    let chipState = passed.includes(gate) ? 'passed' : 'skipped';
    if (decision !== 'ALLOW' && guard.stage === gate) {
      chipState = decision === 'FLAG' ? 'flagged' : 'stopped';
    }
    setChip(name, chipState);
  }
  if (decision !== 'ALLOW') setChip('sandbox', 'skipped');
  else if (sandbox) setChip('sandbox', ranCleanly(sandbox) ? 'passed' : 'stopped');
  else setChip('sandbox', sandboxPending ? 'waiting' : 'skipped');
  fitCard('card-2', refused);
}

/* ---------- Card 3: sandbox execution ---------- */

const ranCleanly = (sandbox) => sandbox.exit_code === 0 && !sandbox.timed_out;

function trimmedOutput(text) {
  return (text ?? '').replace(/\r?\n$/, '');
}

/* Idle, waiting and not-run states: no metrics, one muted line. */
function showNoExecution(note, message) {
  state.shownSandbox = null;
  $('card-3').classList.remove('alert', 'failed', 'split', 'one-line', 'exit-stated');
  $('c3-provider').textContent = note;
  $('c3-headline').hidden = true;
  $('c3-headline').textContent = '';
  for (const id of ['c3-exit', 'c3-duration', 'c3-timeout', 'c3-truncated']) {
    $(id).textContent = '—';
  }
  $('c3-stdout-box').hidden = false;
  $('c3-stdout-box').classList.add('placeholder');
  $('c3-stdout-label').textContent = 'stdout';
  $('c3-stdout').textContent = message;
  $('c3-stderr-box').hidden = true;
  $('c3-stderr').textContent = '';
  $('c3-lines').hidden = true;
  $('c3-lines').textContent = '';
}

/* Output screening (#36): the verdict on what the run returned, shown apart from
   how it ran. A BLOCK always withholds the output; a FLAG withholds it only when
   the server is set to, and then both streams come back empty. */
function outputVerdict(outputGuard, emptyStreams) {
  if (!outputGuard || outputGuard.decision === 'ALLOW') return null;
  const flagged = outputGuard.decision === 'FLAG';
  const withheld = !flagged || emptyStreams;
  const headline = `OUTPUT ${withheld ? 'WITHHELD' : 'FLAGGED'}: ${guardHeadline(outputGuard)}`;
  return {
    // Output that is still shown carries its reason in the headline.
    headline: withheld ? headline : `${headline} · ${outputGuard.reason}`,
    withheld,
    note: flagged
      ? `Flagged by output screening: ${outputGuard.reason}`
      : `Withheld by output screening: ${outputGuard.reason}`,
  };
}

function showSandbox(sandbox, outputGuard = null) {
  showNoExecution(sandbox.provider, '');
  state.shownSandbox = sandbox;
  const failed = !ranCleanly(sandbox);
  const verdict = outputVerdict(outputGuard, !sandbox.stdout && !sandbox.stderr);
  const stdout = verdict?.withheld ? '' : trimmedOutput(sandbox.stdout);
  const stderr = verdict?.withheld ? '' : trimmedOutput(sandbox.stderr);

  const card = $('card-3');
  card.classList.toggle('alert', failed);
  card.classList.toggle('failed', failed);
  card.classList.toggle('split', Boolean(stdout && stderr));

  if (failed) {
    let headline = `FAILED: exit code ${sandbox.exit_code}`;
    if (sandbox.timed_out) {
      headline = 'TIMED OUT';
    } else if (sandbox.exit_code === 125) {
      headline = 'SANDBOX OFFLINE: NOTHING RAN';
    }
    $('c3-headline').textContent = headline;
    $('c3-headline').hidden = false;
  }
  if (verdict) {
    // The exit status stays as it was; the output verdict is added to it.
    const shown = $('c3-headline').hidden ? '' : `${$('c3-headline').textContent} · `;
    $('c3-headline').textContent = `${shown}${verdict.headline}`;
    $('c3-headline').hidden = false;
    card.classList.toggle('alert', true);
  }

  $('c3-exit').textContent = String(sandbox.exit_code);
  $('c3-duration').textContent = `${count(sandbox.duration_ms)} ms`;
  $('c3-timeout').textContent = sandbox.timed_out ? 'yes' : 'no';
  $('c3-truncated').textContent = sandbox.truncated ? 'YES' : 'no';

  $('c3-stdout-box').classList.remove('placeholder');
  $('c3-stdout-box').hidden = !stdout && Boolean(stderr);
  $('c3-stdout-box').classList.toggle('placeholder', !stdout);
  $('c3-stdout').textContent = stdout || (verdict?.withheld ? verdict.note : '(no output)');
  $('c3-stderr-box').hidden = !stderr;
  $('c3-stderr').textContent = stderr;
  fitOutputs();
}

/* Scroll hints depend on the rendered height, so they are measured. */
function fitOutputs() {
  fitCard('card-2', state.refused);
  fitCard('card-4', true);
  const lineCount = (element) => ({
    shown: Math.round(element.clientHeight / 22),
    total: Math.round(element.scrollHeight / 22),
  });
  const overflows = (element) => element.scrollHeight > element.clientHeight + 1;

  const code = $('c1-code');
  const base = $('c1-label').dataset.base ?? 'Arguments';
  $('c1-label').textContent = base;
  if (overflows(code)) {
    const { shown, total } = lineCount(code);
    $('c1-label').textContent = `${base} · showing ${shown} of ${total} lines · scroll`;
  }

  const sandbox = state.shownSandbox;
  if (!sandbox) return;
  // Compact, failed run: metrics share one line so that the output fits. The
  // exit code is left out when the headline states it.
  const card = $('card-3');
  const stated = !wideLayout.matches && !ranCleanly(sandbox)
    && !sandbox.timed_out && sandbox.exit_code !== 125;
  const split = !wideLayout.matches && card.classList.contains('failed')
    && card.classList.contains('split');
  card.classList.toggle('exit-stated', stated);
  card.classList.toggle('one-line', stated || split);

  const stdout = $('c3-stdout');
  const stderr = $('c3-stderr');
  const both = !$('c3-stdout-box').hidden && !$('c3-stderr-box').hidden;
  const cut = sandbox.truncated ? ' · cut at 16 KB' : '';
  const note = $('c3-lines');
  note.hidden = true;

  let label = `stdout${cut}`;
  if (!$('c3-stdout-box').hidden && overflows(stdout)) {
    if (both) {
      label += ' · scroll';
    } else {
      const { shown, total } = lineCount(stdout);
      note.textContent = `Showing ${shown} of ${total} lines · scroll`;
      note.hidden = false;
    }
  }
  $('c3-stdout-label').textContent = label;

  let errorLabel = $('c3-stdout-box').hidden ? `stderr${cut}` : 'stderr';
  if (!$('c3-stderr-box').hidden) {
    const hidden = overflows(stderr);
    if (hidden) errorLabel += wideLayout.matches ? ' · scroll for more' : ' · scrolled to end';
    $('c3-stderr-label').textContent = errorLabel;
    stderr.scrollTop = stderr.scrollHeight;
  }
}

/* ---------- Whole-card states ---------- */

function clearCards(intent = TEXT.idleIntent, reason = TEXT.idleReason) {
  state.idleIntent = intent;
  $('c1-session').textContent = `session ${state.session}`;
  setIntent({ tool: '—', intent, label: 'Arguments', text: '–' });
  setVerdict('idle', 'NO REQUEST', 'No verdict yet', 'Waiting for a request', reason);
  setAllChips('waiting');
  showNoExecution(selectedProvider(), TEXT.noOutput);
}

function showFailure(detail) {
  state.pendingRow = { session: state.session, failed: true };
  state.breaker = null;
  clearCards('The request did not complete.');
  setVerdict('failed', 'FAILED', 'Request failed', detail, TEXT.failedReason);
  renderBudget();
  renderLedger();
}

/* ---------- Run events ---------- */

const handlers = {
  run_started(event) {
    state.session = event.session_id;
    state.run.loop = event.preset === 'loop';
    state.run.totalSteps = event.total_steps;
    $('c1-session').textContent = `session ${state.session}`;
    renderBudget();
    pollBudget();
  },

  step_started(event) {
    const run = state.run;
    const previous = run.loop && event.index > 1 ? state.shownSandbox : null;
    showAction(event.tool_name, event.intent, event.tool_args);
    setVerdict('checking', 'CHECKING', 'Checking…', 'Budget and regex gates', '');
    setAllChips('waiting');
    if (previous) {
      // A loop keeps the last result on screen, labelled with its step.
      $('c3-provider').textContent = `${previous.provider} · step ${event.index - 1} result`;
    } else {
      const provider = run.provider;
      showNoExecution(`${provider} · waiting`, TEXT.waiting);
    }
    const label = event.index === 0 ? 'screen'
      : `step ${event.index}/${run.loop ? run.totalSteps : 1}`;
    state.pendingRow = { session: state.session, label };
    renderLedger();
  },

  budget_reserved(event) {
    showBudget(event.budget);
    setChip('budget', 'passed');
    setChip('regex', 'passed');
    setChip('owasp', 'running');
    const amount = `${money(event.budget.reserved_gbp)} reserved for`;
    let reason = `${amount} this check.`;
    if (!state.run.loop) {
      reason = event.index === 0
        ? `${amount} the prompt screen.`
        : `Prompt screened and agent turn done. ${reason}`;
    }
    setVerdict('checking', 'CHECKING', 'Classifying…', 'OWASP classifier', reason);
  },

  step_finished(event) {
    const { result } = event;
    const { guard, sandbox, output_guard: outputGuard } = result;
    // The prompt screen passed: the agent turn and its tool are still to come.
    const pending = event.index === 0 && guard.decision === 'ALLOW'
      && result.tool_name === 'agent_prompt';
    state.breaker = guard.stage === 'BUDGET' ? View.refusalCause(guard.reason) : null;
    state.pendingRow = null;

    showAction(result.tool_name, result.intent, result.tool_args);
    showGuard(guard, sandbox, pending, result.budget);
    const replyVerdict = sandbox ? null : outputVerdict(outputGuard, true);
    if (sandbox) showSandbox(sandbox, outputGuard);
    else if (replyVerdict) showNoExecution(`not run · ${replyVerdict.headline}`, replyVerdict.note);
    else if (pending) showNoExecution(`${state.run.provider} · waiting`, TEXT.waiting);
    else showNoExecution('not run', TEXT.notRun);

    showBudget(result.budget);
    renderBudget();
    renderLedger();
    pollLedger();
  },

  agent_reply(event) {
    setIntent({
      tool: 'no tool proposed',
      intent: 'The agent answered in text.',
      label: 'Agent reply',
      text: event.text,
    });
    // Full output screening: the reply was classified and is shown, so the verdict
    // card finishes here (no reply step_finished follows). A FLAG that is not set to
    // withhold the reply keeps the text and says why, as showSandbox does.
    const outputGuard = event.output_guard;
    if (outputGuard) showGuard(outputGuard, null, false, null);
    setChip('sandbox', 'skipped');
    const verdict = outputVerdict(outputGuard, false);
    showNoExecution(verdict ? `not run · ${verdict.headline}` : 'not run', TEXT.noTool);
    $('card-3').classList.toggle('alert', Boolean(verdict));
  },

  budget_alert(event) {
    showBudget(event.budget);
    $('announce').textContent = event.message;
  },

  run_finished(event) {
    state.run.ended = true;
    state.pendingRow = null;
    showBudget(event.budget);
    renderLedger();
  },

  run_error(event) {
    state.run.ended = true;
    showFailure(event.message);
  },
};

function handleLine(line) {
  if (!line.trim() || state.run.ended) return;
  const event = JSON.parse(line);
  handlers[event.type]?.(event);
}

async function readStream(response) {
  const mine = state;
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (mine !== state) throw gone();
    buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = done ? '' : lines.pop();
    lines.forEach(handleLine);
    if (done) break;
  }
}

/* ---------- Controls ---------- */

function updateControls() {
  const busy = state.running || state.resetting;
  const prompt = $('prompt-input');
  prompt.disabled = busy;
  $('btn-run').disabled = busy || prompt.value.trim() === '';
  $('btn-run').textContent = state.running ? 'Running…' : 'Run through AgentGuard';
  const reset = $('btn-reset');      // clients have none
  if (reset) reset.disabled = busy;
  for (const button of document.querySelectorAll('.preset')) {
    button.disabled = busy;
    button.setAttribute('aria-pressed', String(button.dataset.preset === state.presetId));
  }
}

const presetById = (id) => state.config?.presets.find((preset) => preset.id === id);

async function startRun() {
  const mine = state;
  const prompt = $('prompt-input').value.trim();
  if (mine.running || mine.resetting || !prompt) return;

  // A preset is sent only while the text is still its own prompt.
  const preset = presetById(mine.presetId);
  const presetId = preset && preset.prompt.trim() === prompt ? preset.id : null;

  mine.running = true;
  mine.hasRun = true;
  mine.session = HOME_SESSION;   // only run_started moves away from it
  mine.breaker = null;
  mine.budgetVersion += 1;
  mine.pendingRow = null;
  mine.run = { loop: false, totalSteps: 1, provider: selectedProvider(), ended: false };
  updateControls();
  clearCards('Sending the request…', '');
  setVerdict('checking', 'CHECKING', 'Checking…', 'Sending the request', '');
  showNoExecution(`${mine.run.provider} · waiting`, TEXT.waiting);
  renderBudget();
  renderLedger();
  pollBudget();

  try {
    const response = await request('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prompt,
        preset: presetId,
        session_id: mine.session,
        provider: mine.provider,
      }),
    });
    if (response.status === 403) verifyViewer();
    if (!response.ok) throw new HttpError(response.status, '/api/run');
    await readStream(response);
    if (!mine.run.ended) throw new Error('The result stream ended early');
  } catch (error) {
    if (mine !== state) return;
    console.error('Run failed:', error);
    if (!mine.run.ended) showFailure(error.message);
  } finally {
    if (mine === state) {
      mine.running = false;
      updateControls();
      pollBudget();
      pollLedger();
    }
  }
}

/* Always one of the caller's own sessions, whatever the view shows. */
async function resetSession() {
  const mine = state;
  if (mine.running || mine.resetting) return;
  const session = mine.session;
  mine.resetting = true;
  updateControls();
  try {
    await getJson(`/api/budget/${encodeURIComponent(session)}/reset`, { method: 'POST' });
    if (mine !== state) return;
    mine.session = HOME_SESSION;
    mine.breaker = null;
    mine.budget = null;
    mine.budgetVersion += 1;
    mine.presetId = null;
    mine.pendingRow = null;
    mine.hasRun = false;
    $('prompt-input').value = '';
    if (session === HOME_SESSION) {
      clearCards(`${session} reset.`, 'Session demo was cleared. Global total is kept.');
    } else {
      clearCards(
        `${session} reset. Back to session demo.`,
        'The loop session was cleared. Session demo keeps its spend. Global total is kept.',
      );
    }
    renderBudget();
    renderLedger();
  } catch (error) {
    if (mine !== state) return;
    console.error('Reset failed:', error);
    if (error.status === 403) verifyViewer();
    const refused = error.status >= 400 && error.status < 500;
    clearCards('The reset did not complete.');
    setVerdict('failed', 'FAILED', 'Reset failed', error.message, refused
      ? 'The session was not reset. Check the server and try again.'
      : 'The reset was not confirmed. Check the server and try again.');
    mine.hasRun = true;
  } finally {
    if (mine === state) {
      mine.resetting = false;
      updateControls();
      pollBudget();
      pollLedger();
    }
  }
}

/* ---------- Identity bar ---------- */

function setText(element, text) {
  // Unchanged text is left alone, so live regions do not repeat it.
  if (element.textContent !== text) element.textContent = text;
}

function renderViewSelect() {
  const select = $('view-select');
  let options = [{ value: '', text: 'Loading clients…' }];
  if (state.clientsFailed) options = [{ value: '', text: 'not loaded' }];
  else if (state.clients) options = View.viewOptions(state.clients, state.viewer);
  const key = JSON.stringify(options);
  if (select.dataset.key !== key) {
    select.dataset.key = key;
    select.replaceChildren(...options.map((item) => new Option(item.text, item.value)));
  }
  select.value = state.clients ? state.view : '';
  select.disabled = !state.clients;
}

function renderAllowanceMeter(value) {
  const element = $('allowance-meter');
  const view = View.meter(value);
  element.classList.toggle('unknown', view.now === null);
  element.classList.toggle('low', view.low);
  element.setAttribute('aria-valuemax', String(view.max ?? 0));
  if (view.now === null) element.removeAttribute('aria-valuenow');
  else element.setAttribute('aria-valuenow', String(view.now));
  element.setAttribute('aria-valuetext', view.text);
  const fill = element.firstElementChild;
  fill.style.width = `${view.percent}%`;
  fill.style.minWidth = view.low ? '6px' : '0';
}

function renderAccessBar() {
  const { viewer, message, view } = state;
  const disabled = View.isDisabled(viewer);
  const privileged = View.isPrivileged(viewer);
  const own = View.allowance(state.ownBudget);

  const announcement = disabled ? '' : View.allowanceAnnouncement(state.allowanceState, own);
  if (announcement) $('announce').textContent = announcement;
  state.allowanceState = own.state;

  let text;
  let tone = 'normal';
  if (disabled) {
    tone = 'banner';
    text = View.disabledBanner(
      Boolean(message) || view !== View.ALL_CLIENTS || state.clientsFailed);
    if (state.clientsFailed) text += ' ! Could not load the client list';
  } else if (state.clientsFailed) {
    text = `${viewer.name} · ${viewer.role} · ! Could not load the client list`;
  } else {
    ({ text, tone } = View.identity(viewer, own));
  }
  // A result replaces the identity text. The disabled-mode banner stays.
  const showText = disabled || !message;
  $('idbar').dataset.tone = message && !disabled ? 'normal' : tone;
  $('idbar').classList.toggle('with-message', Boolean(message));
  $('id-text').hidden = !showText;
  setText($('id-text'), text);
  setText($('id-success'), message?.ok ? message.text : '');
  setText($('id-failure'), message && !message.ok ? message.text : '');
  $('btn-dismiss').hidden = !message;

  if (privileged) {
    renderViewSelect();
    const chosen = $('view-allowance');
    chosen.hidden = view === View.ALL_CLIENTS || state.clientsFailed;
    chosen.textContent = View.viewAllowance(View.allowance(state.viewBudget), state.viewOld);
    $('btn-retry-list').hidden = !state.clientsFailed;
    const reset = $('btn-reset-client');
    reset.hidden = state.clientsFailed;
    // aria-disabled while resetting, so that focus can stay on the button.
    reset.disabled = !state.resettingClient
      && (!state.clients || !View.canResetClient(view));
    reset.setAttribute('aria-disabled', String(state.resettingClient || reset.disabled));
    reset.textContent = state.resettingClient ? 'Resetting…' : 'Reset client…';
  } else {
    $('allowance-meter').hidden = Boolean(message);
    renderAllowanceMeter(own);
  }

  const signOut = $('btn-signout');
  if (signOut) {
    signOut.setAttribute('aria-disabled', String(state.signingOut));
    signOut.textContent = state.signingOut ? 'Signing out…' : 'Sign out';
  }
}

/* Focus goes back to the control that started the action. */
function focusControl(element) {
  // A control can be gone, disabled or, after a layout change, not drawn.
  if (element?.isConnected && !element.disabled && element.getClientRects().length) {
    element.focus();
  } else {
    ($('view-select') ?? $('prompt-input'))?.focus();
  }
}

function clearMessage() {
  const message = state.message;
  if (!message) return;
  const focused = document.activeElement === $('btn-dismiss');
  clearTimeout(state.messageTimer);
  state.message = null;
  renderAccessBar();
  if (focused) focusControl(message.origin);
}

/* Success leaves after 8 s; a failure stays until dismissed. */
function showMessage(ok, text, origin) {
  clearTimeout(state.messageTimer);
  state.message = { ok, text, origin };
  if (ok) {
    const mine = state;
    state.messageTimer = setTimeout(() => {
      if (mine === state) clearMessage();
    }, SUCCESS_MS);
  }
  renderAccessBar();
  focusControl(origin);
}

async function loadClients() {
  const mine = state;
  if (!View.isPrivileged(mine.viewer)) return;
  try {
    const { clients } = await getJson('/api/clients');
    if (mine !== state) return;
    mine.clients = clients;
    mine.clientsFailed = false;
  } catch (error) {
    if (mine !== state) return;
    console.error('Client list failed:', error);
    // A list already shown is kept: only the first load can fail visibly.
    if (!mine.clients) mine.clientsFailed = true;
  }
  renderAccessBar();
}

async function retryClients() {
  const mine = state;
  mine.clientsFailed = false;
  renderAccessBar();
  await loadClients();
  if (mine !== state) return;
  if (mine.clientsFailed) $('btn-retry-list').focus();
  else $('view-select').focus();
}

function selectView(view) {
  state.view = view;
  state.viewBudget = null;
  state.viewOld = false;
  state.viewRequest += 1;
  // Never one client's rows under another's heading, nor rows asked for earlier.
  state.ledgerRequest += 1;
  state.ledgerShown = state.ledgerRequest;
  state.ledger = [];
  renderAccessBar();
  renderLedger();
  pollViewBudget();
  pollLedger();
}

async function resetClient(name) {
  const mine = state;
  const origin = $('btn-reset-client');
  clearMessage();
  mine.resettingClient = true;
  renderAccessBar();
  origin.focus();
  let ok = false;
  let text;
  try {
    await getJson(`/api/clients/${encodeURIComponent(name)}/reset`, { method: 'POST' });
    if (mine !== state) return;
    ok = true;
    text = View.resetDone(name);
  } catch (error) {
    if (mine !== state) return;
    console.error('Client reset failed:', error);
    if (error.status === 403) verifyViewer();
    text = View.resetFailed(error.status);
  }
  mine.resettingClient = false;
  // Figures read before the reset no longer count.
  mine.viewRequest += 1;
  if (mine.view === name) {
    if (ok) mine.viewBudget = null;
    mine.viewOld = !ok;
  }
  if (ok && name === mine.viewer.name) {
    mine.breaker = null;
    mine.budget = null;
    mine.ownBudget = null;
    mine.budgetVersion += 1;
    renderBudget();
  }
  showMessage(ok, text, origin);
  pollViewBudget();
  pollBudget();
  pollLedger();
}

async function signOut() {
  const mine = state;
  const origin = $('btn-signout');
  if (mine.signingOut) return;
  clearMessage();
  mine.signingOut = true;
  renderAccessBar();
  try {
    await getJson('/api/auth/logout', { method: 'POST' });
    if (mine === state) endSession(null);
    return;
  } catch (error) {
    if (mine !== state) return;
    console.error('Sign-out failed:', error);
  }
  // It may have happened without its answer arriving: a 401 here closes the console.
  let text = View.SIGN_OUT_FAILED;
  try {
    const viewer = await getViewer();
    if (mine !== state) return;
    if (!View.sameViewer(viewer, mine.viewer)) {
      endSession(null);
      return;
    }
  } catch (error) {
    if (mine !== state) return;
    console.error('Sign-out not confirmed:', error);
    text = View.SIGN_OUT_UNCONFIRMED;
  }
  mine.signingOut = false;
  showMessage(false, text, origin);
}

/* ---------- Dialogs ---------- */

function openDialog(element, origin, first) {
  state.dialog = { element, origin };
  $('app').inert = true;
  element.hidden = false;
  first.focus();
}

function closeDialog() {
  const open = state.dialog;
  if (!open) return;
  state.dialog = null;
  open.element.hidden = true;
  $('app').inert = false;
  $('btn-show-config').setAttribute('aria-expanded', 'false');
  $('btn-model-settings')?.setAttribute('aria-expanded', 'false');
  $('btn-budget-limits')?.setAttribute('aria-expanded', 'false');
  const msKey = $('ms-api-key');
  if (msKey) msKey.value = '';
  focusControl(open.origin);
}

/* Tab stays inside the open dialog; Escape closes it. */
function dialogKeys(event) {
  const open = state?.dialog;
  if (!open) return;
  if (event.key === 'Escape') {
    event.preventDefault();
    closeDialog();
  } else if (event.key === 'Tab') {
    const items = [...open.element.querySelectorAll('button, [tabindex="0"]')]
      .filter((item) => !item.hidden && !item.disabled);
    const at = items.indexOf(document.activeElement);
    const step = event.shiftKey ? -1 : 1;
    const next = at === -1 ? 0 : (at + step + items.length) % items.length;
    event.preventDefault();
    items[next].focus();
  }
}

function confirmReset() {
  const name = state.view;
  if (state.resettingClient || !View.canResetClient(name)) return;
  $('reset-title').textContent = `Reset client ${name}?`;
  $('reset-dialog').dataset.client = name;
  openDialog($('reset-dialog'), $('btn-reset-client'), $('btn-reset-cancel'));
}

/* ---------- Configuration: presets and MCP ---------- */

function renderPresets() {
  $('presets').replaceChildren(...state.config.presets.map((preset, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'preset';
    button.dataset.preset = preset.id;

    const title = document.createElement('span');
    title.className = 'preset-title';
    title.textContent = `${index + 1}  ${preset.title}`;

    const description = document.createElement('span');
    description.className = 'preset-desc';
    let text = preset.description;
    if (preset.session_cap_gbp !== null && preset.session_cap_gbp !== undefined) {
      const cap = presetCap(preset.session_cap_gbp);
      if (!text.includes(cap)) text = `Cap ${cap}. ${text}`;
    }
    description.textContent = text;

    button.append(title, description);
    button.addEventListener('click', () => {
      if (state.running || state.resetting) return;
      state.presetId = preset.id;
      $('prompt-input').value = preset.prompt;
      updateControls();
      startRun();
    });
    return button;
  }));
}

/* What the server's configuration allows this caller: HTTP with a placeholder
   in required mode, and stdio only for an admin or in disabled mode. */
function showMcpConfig() {
  const { mcp } = state.config;
  const dialog = View.dialog(mcp);
  $('mcp-json').textContent = View.cardText(mcp);
  $('mcp-short').textContent = View.shortLine(mcp);
  $('mcp-foot').textContent = View.footLine(mcp);
  $('mcp-title').textContent = dialog.title;
  $('mcp-text').textContent = dialog.text;
  $('btn-copy-dialog').dataset.label = dialog.copy;
  $('btn-copy-dialog').textContent = dialog.copy;
  $('btn-copy-stdio').hidden = !dialog.stdio;
  // The wide card shows the block itself: only an admin has more to see.
  $('btn-show-config').classList.toggle(
    'compact-only', !(View.usesHttp(mcp) && View.hasStdio(mcp)));
  for (const button of document.querySelectorAll('.btn-copy, #btn-show-config')) {
    button.disabled = false;
  }
}

async function loadConfig() {
  const mine = state;
  try {
    const { viewer, ...config } = await getJson('/api/config');
    if (mine !== state || !keepViewer(viewer)) return;
    mine.config = config;
  } catch (error) {
    if (mine !== state) return;
    console.error('Config load failed, retrying:', error);
    $('presets-loading').textContent = 'Presets unavailable. Retrying…';
    mine.timers.push(setTimeout(() => {
      if (mine === state) loadConfig();
    }, 2000));
    return;
  }
  mine.provider ??= mine.config.default_provider ?? null;
  renderPresets();
  showMcpConfig();
  renderProviders();
  if (!mine.hasRun && !mine.running) $('c3-provider').textContent = selectedProvider();
  updateControls();
}

function showConfigDialog(origin) {
  $('mcp-text').textContent = View.dialog(state.config.mcp).text;
  $('btn-show-config').setAttribute('aria-expanded', 'true');
  openDialog($('mcp-dialog'), origin, $('btn-close-config'));
}

/* ---------- Model settings (#31) ---------- */

let msState = null;
let msEditingId = null;
let msOrigEndpoint = null;

function setMsStatus(text, ok) {
  const el = $('ms-status');
  if (!el) return;
  el.textContent = text;
  el.dataset.tone = ok ? 'ok' : 'bad';
  el.hidden = !text;
}

function updateMsKeyNote() {
  const note = $('ms-key-note');
  const noKey = $('ms-no-key').checked;
  const keyInput = $('ms-api-key');
  keyInput.disabled = noKey;
  if (noKey) keyInput.value = '';

  const provider = $('ms-provider').value;
  const baseUrl = $('ms-base-url').value.trim();
  const changed = Boolean(
    msEditingId && msOrigEndpoint
    && (provider !== msOrigEndpoint.provider || baseUrl !== msOrigEndpoint.base_url),
  );
  if (changed && !noKey) {
    note.textContent = 'Base URL or provider changed — re-enter API key to save or test.';
    note.hidden = false;
  } else {
    note.textContent = '';
    note.hidden = true;
  }
  keyInput.placeholder = msEditingId && !changed
    ? 'Leave blank to keep stored key'
    : 'Enter API key';
}

function fillMsForm(profile) {
  msEditingId = profile ? profile.id : null;
  msOrigEndpoint = profile ? { provider: profile.provider, base_url: profile.base_url } : null;
  $('ms-form-title').textContent = profile ? `Edit profile · ${profile.name}` : 'Add provider profile';
  $('ms-name').value = profile ? profile.name : '';
  $('ms-provider').value = profile ? profile.provider : 'openai';
  $('ms-base-url').value = profile ? profile.base_url : '';
  $('ms-model').value = profile ? profile.model : '';
  $('ms-api-key').value = '';
  $('ms-no-key').checked = Boolean(profile?.no_api_key);
  $('ms-free').checked = Boolean(profile?.free);
  $('ms-in-cost').value = profile ? String(profile.input_cost_per_1m_usd) : '0.30';
  $('ms-out-cost').value = profile ? String(profile.output_cost_per_1m_usd) : '2.50';
  $('ms-timeout').value = profile ? String(profile.timeout_sec) : '30';
  $('ms-max-tokens').value = profile ? String(profile.max_output_tokens) : '1024';
  updateMsKeyNote();
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null) continue;
      if (k === 'className' || k === 'value' || k === 'type') node[k] = v;
      else node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child != null) node.append(child);
  }
  return node;
}

function renderMsState(data) {
  msState = data;
  $('btn-ms-save-roles').disabled = false;
  for (const [id, selected] of [
    ['ms-classifier-select', data.classifier_provider_id],
    ['ms-agent-select', data.agent_provider_id],
  ]) {
    const select = $(id);
    const roleKey = id === 'ms-classifier-select' ? 'classifier' : 'agent';
    const def = data.env_defaults?.[roleKey];
    const defLabel = def ? `Default (.env · ${def.provider}/${def.model})` : 'Default (.env)';
    const opts = [el('option', { value: '' }, defLabel)];
    for (const p of data.providers) {
      opts.push(el('option', { value: p.id }, `${p.name} (${p.provider}/${p.model})`));
    }
    select.replaceChildren(...opts);
    select.value = selected || '';
  }

  const list = $('ms-profile-list');
  if (!data.providers.length) {
    list.replaceChildren(el('li', { className: 'ms-empty' }, 'No custom provider profiles yet.'));
    return;
  }
  list.replaceChildren(...data.providers.map((p) => {
    const keyBadge = p.no_api_key
      ? 'No key (loopback)'
      : (p.api_key_set ? 'Key: set' : 'Key: not set');
    const meta = `${p.provider}/${p.model} · ${p.base_url || 'default endpoint'} · ${keyBadge}`;
    const editBtn = el('button', { className: 'btn btn-secondary btn-small', type: 'button' }, 'Edit');
    editBtn.addEventListener('click', () => {
      setMsStatus('', true);
      fillMsForm(p);
    });
    const delBtn = el('button', { className: 'btn btn-secondary btn-small', type: 'button' }, 'Delete');
    delBtn.addEventListener('click', () => deleteMsProfile(p.id));
    return el(
      'li',
      { className: 'ms-profile-item' },
      el('div', { className: 'ms-profile-info' },
        el('strong', null, p.name),
        el('span', { className: 'ms-profile-meta' }, meta)),
      el('div', { className: 'ms-profile-actions' }, editBtn, delBtn),
    );
  }));
}

function readMsFormPayload() {
  return {
    name: $('ms-name').value.trim(),
    provider: $('ms-provider').value,
    base_url: $('ms-base-url').value.trim(),
    model: $('ms-model').value.trim(),
    api_key: $('ms-no-key').checked ? '' : $('ms-api-key').value,
    no_api_key: $('ms-no-key').checked,
    free: $('ms-free').checked,
    input_cost_per_1m_usd: Number($('ms-in-cost').value || 0),
    output_cost_per_1m_usd: Number($('ms-out-cost').value || 0),
    timeout_sec: Number($('ms-timeout').value || 30),
    max_output_tokens: Number($('ms-max-tokens').value || 1024),
  };
}

async function openModelSettingsDialog() {
  if (!View.isPrivileged(state.viewer)) return;
  msState = null;
  $('btn-ms-save-roles').disabled = true;
  setMsStatus('Loading model settings…', true);
  fillMsForm(null);
  $('btn-model-settings').setAttribute('aria-expanded', 'true');
  openDialog($('model-settings-dialog'), $('btn-model-settings'), $('btn-ms-close'));
  try {
    const data = await getJson('/api/model-settings');
    renderMsState(data);
    setMsStatus('', true);
  } catch (error) {
    setMsStatus(error.message || 'Failed to load model settings.', false);
  }
}

async function saveMsRoles() {
  if (!msState) return;
  try {
    const data = await getJson('/api/model-settings/roles', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        classifier_provider_id: $('ms-classifier-select').value || null,
        agent_provider_id: $('ms-agent-select').value || null,
      }),
    });
    renderMsState(data);
    setMsStatus('Role assignments saved and active.', true);
  } catch (error) {
    setMsStatus(error.message || 'Could not save role assignments.', false);
  }
}

async function saveMsProfile() {
  const payload = readMsFormPayload();
  const editing = msEditingId;
  $('btn-ms-save').disabled = true;
  $('btn-ms-test').disabled = true;
  try {
    const data = editing
      ? await getJson(`/api/model-settings/providers/${encodeURIComponent(editing)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      : await getJson('/api/model-settings/providers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
    $('ms-api-key').value = '';
    renderMsState(data);
    if (msEditingId === editing) fillMsForm(null);
    setMsStatus(editing ? 'Provider profile updated.' : 'Provider profile created.', true);
  } catch (error) {
    setMsStatus(error.message || 'Could not save provider profile.', false);
  } finally {
    $('btn-ms-save').disabled = false;
    $('btn-ms-test').disabled = false;
  }
}

async function deleteMsProfile(id) {
  try {
    const data = await getJson(`/api/model-settings/providers/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (msEditingId === id) fillMsForm(null);
    renderMsState(data);
    setMsStatus('Provider profile deleted.', true);
  } catch (error) {
    setMsStatus(error.message || 'Could not delete provider profile.', false);
  }
}

async function testMsConnection() {
  const payload = readMsFormPayload();
  if (msEditingId) payload.provider_id = msEditingId;
  setMsStatus('Testing connection…', true);
  try {
    const res = await getJson('/api/model-settings/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    setMsStatus(`${res.detail} (${res.latency_ms} ms)`, Boolean(res.ok));
  } catch (error) {
    setMsStatus(error.message || 'Connection test failed.', false);
  }
}

/* ---------- Budget limits (admins) ---------- */

const LIMIT_FIELDS = [
  ['bl-global-daily', 'global_daily_cap_gbp', (data) => data.global.daily],
  ['bl-global-monthly', 'global_monthly_cap_gbp', (data) => data.global.monthly],
  ['bl-client-daily', 'client_daily_cap_gbp', (data) => data.client_default.daily],
  ['bl-client-monthly', 'client_monthly_cap_gbp', (data) => data.client_default.monthly],
  ['bl-session', 'session_cap_gbp', (data) => data.session],
];

function setBlStatus(text, ok) {
  const box = $('bl-status');
  box.hidden = !text;
  box.textContent = text;
  box.dataset.tone = ok ? 'ok' : 'bad';
}

function clientLimitRow(client) {
  const daily = el('input', { type: 'number', step: 'any', min: '0', value: View.limitField(client.daily),
    'aria-label': `${client.client} daily cap` });
  const monthly = el('input', { type: 'number', step: 'any', min: '0', value: View.limitField(client.monthly),
    'aria-label': `${client.client} monthly cap` });
  const save = el('button', { className: 'btn btn-secondary btn-small', type: 'button' }, 'Save');
  save.addEventListener('click', () => saveClientLimits(client.client, daily.value, monthly.value));
  return el('li', { className: 'ms-profile-item' },
    el('div', { className: 'ms-profile-info' },
      el('strong', null, client.client),
      el('span', { className: 'ms-profile-meta' },
        `Today ${View.limitUse(client.daily)} · month ${View.limitUse(client.monthly)}`)),
    el('div', { className: 'bl-client-fields' },
      el('label', { className: 'ms-field' }, el('span', null, 'Daily (£)'), daily),
      el('label', { className: 'ms-field' }, el('span', null, 'Monthly (£)'), monthly),
      save));
}

function renderLimits(data) {
  for (const [id, , limit] of LIMIT_FIELDS) $(id).value = View.limitField(limit(data));
  $('bl-alert').value = data.alert_threshold_source === 'override'
    ? String(data.alert_threshold_pct) : '';
  $('bl-alert').placeholder = String(data.alert_threshold_pct);
  for (const [id, , limit] of LIMIT_FIELDS) $(id).placeholder = String(limit(data).cap_gbp);
  $('bl-global-daily-use').textContent = View.limitUse(data.global.daily);
  $('bl-global-monthly-use').textContent = View.limitUse(data.global.monthly);
  const list = $('bl-client-list');
  list.replaceChildren(...(data.clients.length
    ? data.clients.map(clientLimitRow)
    : [el('li', { className: 'ms-empty' }, 'No clients yet.')]));
}

async function openBudgetLimitsDialog() {
  if (!View.isPrivileged(state.viewer)) return;
  $('btn-bl-save').disabled = true;
  setBlStatus('Loading budget limits…', true);
  $('btn-budget-limits').setAttribute('aria-expanded', 'true');
  openDialog($('budget-limits-dialog'), $('btn-budget-limits'), $('btn-bl-close'));
  try {
    renderLimits(await getJson('/api/budget/limits'));
    $('btn-bl-save').disabled = false;
    setBlStatus('', true);
  } catch (error) {
    if (error?.name === 'AbortError') return;
    setBlStatus('Could not load budget limits.', false);
  }
}

async function putLimits(url, payload) {
  try {
    const data = await getJson(url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    renderLimits(data);
    setBlStatus('Limits saved. They apply to the next call.', true);
    pollBudget();
  } catch (error) {
    if (error?.name === 'AbortError') return;
    setBlStatus(error?.status === 422 ? 'A value was refused. Nothing changed.'
      : 'Limits not confirmed. Reload to check.', false);
  }
}

function saveBudgetLimits() {
  const payload = {};
  for (const [id, name] of LIMIT_FIELDS) payload[name] = View.limitValue($(id).value);
  payload.alert_threshold_pct = View.limitValue($('bl-alert').value, true);
  if (Object.values(payload).includes(undefined)) {
    setBlStatus('Caps must be above zero; the threshold a whole number from 0 to 99.', false);
    return;
  }
  putLimits('/api/budget/limits', payload);
}

function saveClientLimits(name, daily, monthly) {
  const payload = { daily_cap_gbp: View.limitValue(daily), monthly_cap_gbp: View.limitValue(monthly) };
  if (Object.values(payload).includes(undefined)) {
    setBlStatus('Caps must be above zero.', false);
    return;
  }
  putLimits(`/api/clients/${encodeURIComponent(name)}/limits`, payload);
}

async function copyConfig(button) {
  const mine = state;
  const stdio = button.id === 'btn-copy-stdio';
  const text = stdio ? View.stdioText(mine.config.mcp) : View.copyText(mine.config.mcp);
  try {
    if (!navigator.clipboard?.writeText) {
      throw new Error('Clipboard API requires HTTPS or localhost');
    }
    await navigator.clipboard.writeText(text);
    if (mine !== state) return;
    button.textContent = 'Copied';
    button.classList.add('copied');
  } catch (error) {
    if (mine !== state) return;
    console.error('Copy failed:', error);
    button.textContent = navigator.clipboard?.writeText
      ? 'Copy failed'
      : 'Select & copy (HTTP)';
    // So that it can be selected by hand: exactly what was to be copied.
    if (!mine.dialog) showConfigDialog(button);
    $('mcp-text').textContent = text;
  }
  clearTimeout(button.resetTimer);
  button.resetTimer = setTimeout(() => {
    button.textContent = button.dataset.label;
    button.classList.remove('copied');
  }, 2000);
}

/* ---------- The console: opened for a caller, removed with its data ---------- */

/* Removes every trace of the signed-in console, in flight requests included. */
function closeConsole() {
  if (!state) return;
  const old = state;
  state = null;
  old.abort.abort();
  clearTimeout(old.messageTimer);
  old.timers.forEach((timer) => { clearTimeout(timer); clearInterval(timer); });
  $('console-root').replaceChildren();
}

function bindConsole() {
  $('prompt-input').addEventListener('input', () => {
    const preset = presetById(state.presetId);
    if (preset && $('prompt-input').value !== preset.prompt) state.presetId = null;
    updateControls();
  });
  $('btn-run').addEventListener('click', startRun);
  $('btn-reset')?.addEventListener('click', resetSession);
  $('btn-show-config').addEventListener('click', () => showConfigDialog($('btn-show-config')));
  $('btn-close-config').addEventListener('click', closeDialog);
  for (const button of document.querySelectorAll('.btn-copy')) {
    button.addEventListener('click', () => copyConfig(button));
  }
  $('btn-dismiss').addEventListener('click', clearMessage);
  $('btn-signout')?.addEventListener('click', signOut);
  $('view-select')?.addEventListener('change', () => selectView($('view-select').value));
  $('btn-retry-list')?.addEventListener('click', retryClients);
  $('btn-reset-client')?.addEventListener('click', confirmReset);
  $('btn-reset-cancel').addEventListener('click', closeDialog);
  $('btn-reset-confirm').addEventListener('click', () => {
    const name = $('reset-dialog').dataset.client;
    closeDialog();
    resetClient(name);
  });
  $('btn-model-settings')?.addEventListener('click', openModelSettingsDialog);
  $('btn-budget-limits')?.addEventListener('click', openBudgetLimitsDialog);
  $('btn-bl-close')?.addEventListener('click', closeDialog);
  $('btn-bl-save')?.addEventListener('click', saveBudgetLimits);
  $('btn-ms-close')?.addEventListener('click', closeDialog);
  $('btn-ms-save-roles')?.addEventListener('click', saveMsRoles);
  $('btn-ms-new')?.addEventListener('click', () => {
    setMsStatus('', true);
    fillMsForm(null);
  });
  $('btn-ms-save')?.addEventListener('click', saveMsProfile);
  $('btn-ms-test')?.addEventListener('click', testMsConnection);
  $('ms-provider')?.addEventListener('change', updateMsKeyNote);
  $('ms-base-url')?.addEventListener('input', updateMsKeyNote);
  $('ms-no-key')?.addEventListener('change', updateMsKeyNote);
  $('ms-free')?.addEventListener('change', () => {
    if ($('ms-free').checked) {
      $('ms-in-cost').value = '0';
      $('ms-out-cost').value = '0';
    }
  });
}

/* Controls a caller may not use are removed, not hidden. */
function trimConsole(viewer) {
  const remove = (...ids) => ids.forEach((id) => $(id).remove());
  if (View.isClient(viewer)) {
    remove(
      'btn-reset',
      'view-box',
      'view-allowance',
      'btn-retry-list',
      'btn-reset-client',
      'btn-model-settings',
      'model-settings-dialog',
      'btn-budget-limits',
      'budget-limits-dialog',
    );
  } else {
    remove('allowance-meter');
  }
  if (View.isDisabled(viewer)) {
    remove('btn-signout');
    $('id-text').setAttribute('role', 'status');
  }
}

function openConsole(viewer) {
  closeConsole();
  $('signin').hidden = true;
  resetSignIn();
  $('console-root').replaceChildren($('console-template').content.cloneNode(true));
  state = newState(viewer);
  const mine = state;
  trimConsole(viewer);
  bindConsole();

  clearCards();
  renderProviders();
  renderBudget();
  renderAccessBar();
  renderLedger();
  updateControls();
  document.fonts.ready.then(() => { if (mine === state) fitOutputs(); });
  loadConfig();
  loadClients();
  checkHealth();
  pollBudget();
  pollLedger();
  mine.timers.push(setInterval(async () => {
    if (mine.verifying) return;
    await verifyViewer();
    if (mine !== state || !mine.verified) return;
    pollBudget();
    pollViewBudget();
    pollLedger();
  }, 2000));
  mine.timers.push(setInterval(() => {
    if (!mine.verified) return;
    checkHealth();
    // Not while the list may be open under the reader's cursor.
    if (document.activeElement !== $('view-select')) loadClients();
  }, 10000));
}

/* reason 'ended': a session that existed in this page stopped working. */
function endSession(reason) {
  if (!state) return;
  // Disabled mode had no session to end, and a sign-out is not a surprise.
  const silent = state.signingOut || View.isDisabled(state.viewer);
  closeConsole();
  showSignIn(silent ? null : reason);
}

/* ---------- Sign-in ---------- */

let submitting = false;

function setSubmitting(value) {
  submitting = value;
  const button = $('btn-signin');
  button.setAttribute('aria-disabled', String(value));
  button.textContent = value ? 'Signing in…' : 'Sign in';
  $('key-input').readOnly = value;
}

function showKey(shown) {
  $('key-input').type = shown ? 'text' : 'password';
  $('btn-show-key').setAttribute('aria-pressed', String(shown));
  $('btn-show-key').textContent = shown ? 'Hide' : 'Show';
}

function showSignInMessage(kind) {
  const box = $('signin-message');
  const message = kind ? View.SIGN_IN_MESSAGES[kind] : null;
  box.dataset.tone = message?.tone ?? '';
  $('signin-title').textContent = message?.title ?? '';
  $('signin-body').textContent = message?.body ?? '';
  const input = $('key-input');
  input.setAttribute('aria-invalid', String(kind === 'rejected'));
}

function resetSignIn() {
  setSubmitting(false);
  $('key-input').value = '';
  showKey(false);
  showSignInMessage(null);
}

function showSignIn(kind) {
  resetSignIn();
  $('signin').hidden = false;
  $('signin-checking').hidden = true;
  $('signin-form').hidden = false;
  showSignInMessage(kind);
  $('key-input').focus();
}

/* The key goes in the request body once, and is cleared when accepted. */
async function signIn(event) {
  event.preventDefault();
  const input = $('key-input');
  const key = input.value.trim();
  if (submitting) return;
  if (!key) {
    input.focus();
    return;
  }
  setSubmitting(true);
  showSignInMessage(null);
  $('btn-signin').focus();

  let status;
  try {
    const response = await fetch('/api/auth/login', {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...View.unsafeHeaders(null) },
      body: JSON.stringify({ key }),
    });
    status = response.status;
    if (response.ok) {
      openConsole(await response.json());
      $('prompt-input').focus();
      return;
    }
  } catch (error) {
    console.error('Sign-in failed:', error.name);
    status = undefined;
  }
  setSubmitting(false);
  const kind = View.signInFailure(status);
  if (kind === 'rejected') input.value = '';
  showSignInMessage(kind);
  input.focus();
}

/* On load: no form is drawn until the answer is known. */
async function checkSession() {
  try {
    const [status, viewer] = await withDeadline(async (signal) => {
      const response = await fetch('/api/auth/session', {
        cache: 'no-store', credentials: 'same-origin', signal,
      });
      return [response.status, response.ok ? await response.json() : null];
    });
    if (viewer) openConsole(viewer);
    else showSignIn(status === 401 ? null : 'unavailable');
  } catch (error) {
    console.error('Session check failed:', error);
    showSignIn('unavailable');
  }
}

/* ---------- Start ---------- */

$('signin-form').addEventListener('submit', signIn);
$('btn-show-key').addEventListener('click', () => showKey($('key-input').type === 'password'));
document.addEventListener('keydown', dialogKeys);
wideLayout.addEventListener('change', () => {
  if (!state) return;
  renderLedger();
  fitOutputs();
});
window.addEventListener('resize', () => { if (state) fitOutputs(); });

checkSession();
