/*
 * What the console says about identity, budgets and access (design page
 * "Access (#33)"). Pure functions of server data: no DOM, no requests, no
 * storage, so they are tested without a browser. Everything returned is plain
 * text, which console.js writes with textContent.
 */
'use strict';

(() => {
  const isNumber = (value) => typeof value === 'number' && Number.isFinite(value);
  const money = (value) => (isNumber(value) ? `£${value.toFixed(5)}` : '£—');

  function globalCap(value) {
    if (!isNumber(value)) return '£—';
    const short = value.toFixed(2);
    return `£${Number(short) === value ? short : value.toFixed(4)}`;
  }

  /* ---------- Requests ---------- */

  /* A signed-in console sends its CSRF token. Sign-in and disabled mode have
     none and send the header that only a same-origin page can add. */
  const unsafeHeaders = (csrfToken) => (csrfToken
    ? { 'X-CSRF-Token': csrfToken }
    : { 'X-Requested-With': 'AgentGuard' });

  /* ---------- Sign-in ---------- */

  const SIGN_IN_MESSAGES = {
    rejected: {
      tone: 'bad',
      title: '✕ Key not accepted',
      body: 'Check that you pasted the whole key and that it has not been revoked.',
    },
    busy: {
      tone: 'warn',
      title: '! Too many attempts',
      body: 'Wait a moment, then try again.',
    },
    unavailable: {
      tone: 'warn',
      title: '! Could not complete sign-in',
      body: 'The server is busy or cannot be reached. Try again.',
    },
    ended: {
      tone: 'warn',
      title: '! Your session has ended',
      body: 'It expired or was revoked. Sign in again to continue.',
    },
  };

  /* 422 is a key too long to be one. No status means no answer. */
  function signInFailure(status) {
    if (status === 401 || status === 422) return 'rejected';
    return status === 429 ? 'busy' : 'unavailable';
  }

  /* ---------- Who is looking ---------- */

  const isDisabled = (viewer) => viewer.auth_mode === 'disabled';
  const isClient = (viewer) => !isDisabled(viewer) && viewer.role !== 'admin';
  /* Sees global figures and other clients, and may reset. */
  const isPrivileged = (viewer) => !isClient(viewer);

  const sameViewer = (one, other) => ['name', 'role', 'auth_mode', 'csrf_token']
    .every((key) => one[key] === other[key]);

  /* ---------- Allowance ---------- */

  const EPSILON = 1e-9;

  /* What is left of a client's allowance. `budget` is a BudgetStatus. */
  function allowance(budget) {
    if (!budget) return { state: 'unknown' };
    const cap = budget.client_cap_gbp;
    const spent = budget.client_spent_gbp;
    const reserved = budget.client_reserved_gbp;
    // Local callers have no client, so no allowance.
    if (cap === null || cap === undefined) return { state: 'none' };
    if (![cap, spent, reserved].every(isNumber)) return { state: 'unknown' };

    const left = Math.max(0, cap - spent - reserved);
    let state = 'normal';
    if (spent >= cap - EPSILON) state = 'used';
    else if (left <= EPSILON) state = 'held';
    else if (left < cap * 0.1) state = 'low';
    return { state, cap, left: state === 'used' || state === 'held' ? 0 : left };
  }

  const leftOfCap = (value) => `${money(value.left)} of ${money(value.cap)}`;
  const TONES = { low: 'low', held: 'low', used: 'used' };

  /* The identity bar of a signed-in caller. */
  function identity(viewer, value) {
    const admin = viewer.role === 'admin';
    const lead = `${viewer.name} · ${viewer.role} · `;
    const own = admin ? 'own allowance' : 'allowance';
    let text;
    if (value.state === 'normal') {
      text = `${own} ${leftOfCap(value)}${admin ? '' : ' left'}`;
    } else if (value.state === 'low') {
      text = `${own} low: ${leftOfCap(value)} left`;
    } else if (value.state === 'held') {
      text = `${money(0)} available now: running calls hold the rest`;
    } else if (value.state === 'used') {
      text = admin
        ? 'own allowance used up. Choose your name in View, then Reset client.'
        : 'allowance used up. Ask an administrator to reset it.';
    } else {
      text = `${own} —`;
    }
    return { text: lead + text, tone: TONES[value.state] ?? 'normal' };
  }

  /* Announced politely, and only when it becomes low or used up. */
  function allowanceAnnouncement(previous, value) {
    if (value.state === previous) return '';
    if (value.state === 'low') return `Allowance low: ${leftOfCap(value)} left.`;
    return value.state === 'used' ? 'Allowance used up.' : '';
  }

  /* role=meter, showing what is left. `now` null: unknown. */
  function meter(value) {
    if (!isNumber(value.cap)) {
      return { now: null, max: null, percent: 0, text: '—', low: false };
    }
    return {
      now: value.left,
      max: value.cap,
      percent: value.cap > 0 ? Math.min(100, (value.left / value.cap) * 100) : 0,
      text: `${money(value.left)} of ${money(value.cap)} left`,
      low: value.state === 'low',
    };
  }

  /* The selected client's figure beside the view selector. */
  function viewAllowance(value, old) {
    if (value.state === 'none') return 'No client allowance';
    if (!isNumber(value.cap)) return '—';
    return old ? `${money(value.left)} left (old)` : `${leftOfCap(value)} left`;
  }

  const DISABLED_BANNER = '⚠ Sign-in is off: anyone on this computer is administrator.';
  /* The short form is used when more than the two controls share the bar. */
  const disabledBanner = (short) => (short ? DISABLED_BANNER : `${DISABLED_BANNER} Local use only.`);

  /* ---------- Budget figures ---------- */

  /* The lower of what the session and the allowance have left. */
  const available = (budget) => money(budget ? Math.max(0, budget.remaining_gbp) : null);

  function headerSession(viewer, session) {
    return !isDisabled(viewer) && viewer.role === 'admin' ? `your ${session}` : session;
  }

  /* Today's global figures, and this month's where the server sends them (UTC). */
  function globalFigures(budget) {
    if (!budget) return 'Global —';
    if (!isNumber(budget.global_monthly_cap_gbp)) {
      return `Global ${money(budget.global_spent_gbp)} / ${globalCap(budget.global_cap_gbp)}`;
    }
    return `Global today ${money(budget.global_spent_gbp)} / ${globalCap(budget.global_cap_gbp)}`
      + ` · month ${money(budget.global_monthly_spent_gbp)}`
      + ` / ${globalCap(budget.global_monthly_cap_gbp)}`;
  }

  /* A client's monthly allowance, after its daily one. */
  function monthFigures(budget) {
    if (!isNumber(budget?.client_monthly_cap_gbp)) return '';
    const used = (budget.client_monthly_spent_gbp ?? 0) + (budget.client_monthly_reserved_gbp ?? 0);
    const left = Math.max(0, budget.client_monthly_cap_gbp - used);
    return ` · month ${money(left)} of ${money(budget.client_monthly_cap_gbp)} left`;
  }

  /* The alerts now active, as one line, or '' for none. */
  function alertLine(budget) {
    const alerts = budget?.alerts ?? [];
    if (!alerts.length) return '';
    const parts = alerts.map((alert) => {
      const name = alert.window === 'session' ? 'Session'
        : `${alert.scope[0].toUpperCase()}${alert.scope.slice(1)} ${alert.window}`;
      return `${name} budget at ${alert.pct}%`;
    });
    return `⚠ ${parts.join(' · ')}`;
  }

  function headerDetail(viewer, budget) {
    const now = `Available now ${available(budget)}`;
    return isClient(viewer) ? now : `${now} · ${globalFigures(budget)}`;
  }

  /* The line under the token counts on card 4. */
  function cardLine(viewer, budget) {
    if (!isClient(viewer)) return `${globalFigures(budget)} · all sessions`;
    const value = allowance(budget);
    if (!isNumber(value.cap)) return 'Your allowance —';
    return (value.state === 'held'
      ? `Allowance: ${money(0)} available of ${money(value.cap)}`
      : `Your allowance ${leftOfCap(value)} left`) + monthFigures(budget);
  }

  // How the server starts the reason of a model-block refusal (core/budget_store.py).
  const BLOCK_PREFIX = 'Budget: model blocked after a charge above its reservation';
  const CAP_REASON = new RegExp('^Budget cap: (?:the|this call could exceed the)'
    + ' (session|client(?: daily| monthly)?|global(?: daily| monthly)?) cap');

  /* Why the server refused: 'block', the cap that it names, or 'cap' when it names
     none, as for a client when another caller's spend is the cause. Never a guess. */
  function refusalCause(reason) {
    if (reason.startsWith(BLOCK_PREFIX)) return 'block';
    return CAP_REASON.exec(reason)?.[1] ?? 'cap';
  }

  const refusalReason = (reason, budget) => (refusalCause(reason) === 'block'
    ? reason : `${reason} Available now ${available(budget)}.`);

  /* breaker: the cause of the latest refusal, or null. Only an admin is sent the
     names of blocked models. */
  function cardNote(breaker, budget) {
    const blocked = (budget?.blocked_models ?? []).join(', ');
    const named = blocked ? ` Blocked: ${blocked}.` : '';
    const block = 'a model is blocked after a charge above its reservation.';
    if (breaker === 'block') {
      return {
        text: `Circuit breaker open: ${block} Reset does not clear it.${named}`, alert: true };
    }
    if (breaker === 'cap') return { text: 'Budget cap: the call was not made', alert: true };
    if (breaker) {
      return { text: `Circuit breaker open: next call would exceed the ${breaker} cap`, alert: true };
    }
    let text = 'Within budget';
    const state = allowance(budget).state;
    if (!budget) text = 'Loading budget…';
    else if (state === 'used') text = 'Budget cap: allowance used up';
    else if (budget.is_exceeded) text = 'Budget cap reached';
    else if (blocked) text = `A${block.slice(1)}${named}`;
    else if (state === 'held') text = 'Waiting for running calls';
    return { text, alert: false };
  }

  const breakerWord = (breaker) => (breaker === 'block' ? 'MODEL BLOCKED' : 'BREAKER OPEN');

  /* ---------- Budget limits (admins) ---------- */

  /* A limit field as the API takes it: '' clears the override (null). undefined:
     not a valid value, which is not sent. */
  function limitValue(text, whole = false) {
    const trimmed = String(text ?? '').trim();
    if (trimmed === '') return null;
    const value = Number(trimmed);
    if (!Number.isFinite(value)) return undefined;
    if (whole) return Number.isInteger(value) && value >= 0 && value <= 99 ? value : undefined;
    return value > 0 ? value : undefined;
  }

  /* What an override field shows: its value if an admin set it, else empty. */
  const limitField = (limit) => (limit?.source === 'override' ? String(limit.cap_gbp) : '');

  const limitUse = (limit) => (limit && isNumber(limit.spent_gbp)
    ? `${money(limit.spent_gbp)} spent, ${money(limit.reserved_gbp ?? 0)} reserved`
      + ` of ${money(limit.cap_gbp)}${limit.source === 'override' ? '' : ' (default)'}`
    : '');

  /* ---------- View selector and ledger ---------- */

  const ALL_CLIENTS = '';

  function viewOptions(names, viewer) {
    const disabled = isDisabled(viewer);
    const all = new Set([...names, viewer.name, 'local']);
    const first = disabled ? [] : [{ value: viewer.name, text: `${viewer.name} (you)` }];
    if (!disabled) all.delete(viewer.name);
    return [
      { value: ALL_CLIENTS, text: 'All clients' },
      ...first,
      ...[...all].sort().map((name) => ({ value: name, text: name })),
    ];
  }

  /* "local" has no client allowance and the API refuses to reset it. */
  const canResetClient = (view) => view !== ALL_CLIENTS && view !== 'local';

  function ledgerTitle(viewer, view) {
    let whose = 'YOUR SESSIONS';
    if (isPrivileged(viewer)) whose = view || 'ALL CLIENTS';
    return `LEDGER · ${whose} · newest last`;
  }

  const ledgerSession = (viewer, client, session) => (
    isPrivileged(viewer) ? `${client}/${session}` : session);

  /* ---------- Reset client ---------- */

  const resetDone = (name) => `✓ ${name} reset. Recorded spend cleared.`;

  /* Only a 4xx answer is a definite refusal: anything else may have happened. */
  const resetFailed = (status) => (status >= 400 && status < 500
    ? '✕ Reset refused. Nothing changed.'
    : '✕ Reset not confirmed. Retry.');

  const SIGN_OUT_FAILED = '✕ Sign-out failed. Still signed in: retry, or ask an admin to end sessions.';
  /* No answer, and no answer to the check that followed. */
  const SIGN_OUT_UNCONFIRMED = '✕ Sign-out not confirmed: you may still be signed in. Retry.';

  /* ---------- MCP ---------- */

  const quote = (value) => JSON.stringify(value);
  const inline = (object) => `{ ${Object.entries(object)
    .map(([key, value]) => `${quote(key)}: ${quote(value)}`).join(', ')} }`;

  /* Required mode sends an HTTP form with a placeholder, never a key. */
  const usesHttp = (mcp) => Boolean(mcp.http);
  const hasStdio = (mcp) => Boolean(mcp.command);

  /* The script path works from any directory; module form needs the cwd. */
  function stdioServer(mcp) {
    return mcp.script_path
      ? { command: mcp.command, args: [mcp.script_path] }
      : { command: mcp.command, args: mcp.args, cwd: mcp.cwd };
  }

  function stdioText(mcp) {
    const lines = Object.entries(stdioServer(mcp))
      .map(([key, value]) => `    ${quote(key)}: ${quote(value)}`);
    return `{ "mcpServers": { "agentguard": {\n${lines.join(',\n')} } } }`;
  }

  /* Indented for the dialog and the clipboard, the one header on one line. */
  function httpText(mcp) {
    const { headers, ...rest } = mcp.http;
    const fields = Object.entries(rest)
      .map(([key, value]) => `      ${quote(key)}: ${quote(value)},`).join('\n');
    return `{\n  "mcpServers": {\n    "agentguard": {\n${fields}\n`
      + `      "headers": ${inline(headers)}\n    }\n  }\n}`;
  }

  /* The same block in the two lines the wide card has room for. */
  function httpCardText(mcp) {
    const { headers, ...rest } = mcp.http;
    const first = Object.entries(rest)
      .map(([key, value]) => `${quote(key)}: ${quote(value)}`).join(', ');
    return `{ "mcpServers": { "agentguard": { ${first},\n  "headers": ${inline(headers)} } } }`;
  }

  /* What "Copy config" copies, and what the wide card shows. */
  const copyText = (mcp) => (usesHttp(mcp) ? httpText(mcp) : stdioText(mcp));
  const cardText = (mcp) => (usesHttp(mcp) ? httpCardText(mcp) : stdioText(mcp));

  function shortLine(mcp) {
    if (!usesHttp(mcp)) return `stdio, or HTTP at ${mcp.url}`;
    if (hasStdio(mcp)) return 'HTTP with your key · stdio is local only (Show config)';
    const port = /:(\d+)\//.exec(mcp.url);
    const tail = port ? `…:${port[1]}/mcp` : mcp.url;
    return `HTTP ${tail} with Bearer <your key>`;
  }

  function footLine(mcp) {
    if (!usesHttp(mcp)) {
      return `Same policy and budget over stdio, or Streamable HTTP at ${mcp.url}`;
    }
    return hasStdio(mcp)
      ? 'Copies this HTTP block. stdio (Show config): local only, separate sessions, '
        + 'not charged to a client.'
      : 'Replace <your key>. Copy config copies this block.';
  }

  /* A server path in short form, for the dialog. Copying gives it in full. */
  function shortPath(path, cwd) {
    return cwd && path.startsWith(`${cwd}/`) ? `<path>${path.slice(cwd.length)}` : path;
  }

  function dialog(mcp) {
    if (!usesHttp(mcp)) {
      return {
        title: 'Connect your agent (MCP)',
        text: `${stdioText(mcp)}\n\n${footLine(mcp)}`,
        copy: 'Copy config',
        stdio: false,
      };
    }
    const title = 'Connect your agent (MCP over HTTP)';
    if (!hasStdio(mcp)) {
      return {
        title,
        text: `${httpText(mcp)}\n\nReplace <your key> yourself. `
          + 'The console never shows or copies a real key.',
        copy: 'Copy config',
        stdio: false,
      };
    }
    const server = stdioServer(mcp);
    const args = server.args.map((arg) => shortPath(arg, mcp.cwd)).join(' ');
    return {
      title,
      text: `HTTP (copied by Copy HTTP)\n${httpText(mcp)}\n\n`
        + 'stdio (copied by Copy stdio): local only, separate sessions, not charged to a client\n'
        + `command: ${shortPath(server.command, mcp.cwd)}   args: ${args}`,
      copy: 'Copy HTTP',
      stdio: true,
    };
  }

  const AccessView = Object.freeze({
    ALL_CLIENTS,
    BLOCK_PREFIX,
    SIGN_IN_MESSAGES,
    SIGN_OUT_FAILED,
    SIGN_OUT_UNCONFIRMED,
    allowance,
    allowanceAnnouncement,
    alertLine,
    available,
    breakerWord,
    canResetClient,
    cardLine,
    cardNote,
    cardText,
    copyText,
    dialog,
    disabledBanner,
    footLine,
    globalCap,
    hasStdio,
    headerDetail,
    headerSession,
    identity,
    isClient,
    isDisabled,
    isNumber,
    isPrivileged,
    ledgerSession,
    limitField,
    limitUse,
    limitValue,
    ledgerTitle,
    meter,
    money,
    refusalCause,
    refusalReason,
    resetDone,
    resetFailed,
    sameViewer,
    shortLine,
    signInFailure,
    stdioText,
    unsafeHeaders,
    usesHttp,
    viewAllowance,
    viewOptions,
  });

  if (typeof module === 'object' && module.exports) module.exports = AccessView;
  else globalThis.AccessView = AccessView;
})();
