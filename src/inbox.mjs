import { same, credential, reserveAuthentication, auditEvent, json, noStore } from './security.mjs';
// Evolve Inbox: receive Forward Email webhooks, store messages in Netlify Blobs, and read them at /mail.
// Server-only settings: MAIL_HOOK_SECRET and MAIL_PASSWORD; optional MAIL_HOOK_SIGNING_KEY and MAIL_OIDC_* (docs/auth-oidc.md).
// No credentials or real messages belong in this source.
import { createHash } from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { InvalidMail, readIncoming } from './incoming.mjs';
import { metadata, updateIndex, writeJSON } from './mail-store.mjs';
import { createOidc } from './oidc.mjs';

// Least privilege per API route. The shared password and IdP admins hold 'admin', which includes 'reader'.
const FIXED_ROUTES = { '/mail/api/messages': 'messages', '/mail/api/status': 'status', '/mail/api/session': 'session' };
const permissions = { 'GET session': 'reader', 'GET messages': 'reader', 'GET message': 'reader', 'DELETE message': 'admin', 'GET status': 'admin' };

/** An inbox for one owner, or for IdP-authenticated readers and admins. Storage, settings, telemetry and the IdP fetch are injectable for tests. */
export function createInbox({
  store = () => getStore({ name: 'mail', consistency: 'strong' }),
  setting = (name) => globalThis.Netlify?.env.get(name) ?? process.env[name] ?? '',
  label = 'Evolve Inbox',
  now = Date.now,
  audit = (event) => console.info(JSON.stringify(event)),
  fetch = globalThis.fetch,
} = {}) {
  const oidc = createOidc({ setting, store, fetch, now });
  async function receive(req) {
    let item = await readIncoming(req, setting('MAIL_HOOK_SIGNING_KEY'));
    const s = store();
    const cap = messageCap(setting('MAIL_MAX_MESSAGES'));
    if (cap) {
      // Simultaneous deliveries can pass the cap by a few; nothing is evicted, so the list never drops real mail.
      const index = (await s.get('index', { type: 'json' })) ?? [];
      if (index.length >= cap && !index.some((m) => m.id === item.id)) throw new InvalidMail('The inbox is full. Delete messages to receive more.', 507);
    }
    if (s.receiveMessage) {
      await s.receiveMessage(item);
      return new Response('ok', { headers: noStore });
    }
    const key = `msg/${item.id}`;
    if (!await writeJSON(s, key, item, { onlyIfNew: true })) {
      item = await s.get(key, { type: 'json' });
      if (!item) throw new Error('Delivery changed during retry');
    }
    await updateIndex(s, (index) => index.some((m) => m.id === item.id) ? index
      : [metadata(item), ...index].sort((a, b) => b.receivedAt - a.receivedAt || b.id.localeCompare(a.id)).slice(0, 2000));
    return new Response('ok', { headers: noStore });
  }

  return async (req, context = {}) => {
    const record = (event, surface, details) => auditEvent(audit, event, surface, now(), details);
    const { pathname } = new URL(req.url);
    // Only "on" (the default when unset) keeps the shared password; any other value turns it off.
    const passwordSetting = setting('MAIL_PASSWORD_LOGIN').trim().toLowerCase();
    const passwordLogin = passwordSetting === '' || passwordSetting === 'on';
    if (passwordSetting !== '' && passwordSetting !== 'on' && passwordSetting !== 'off') console.error('MAIL_PASSWORD_LOGIN must be on or off; password sign-in is off until it is.');

    if (pathname.startsWith('/mail/auth/')) return oidc.route(req, record);

    if (pathname.startsWith('/mail/hook/')) {
      if (req.method !== 'POST' || !credential(pathname.slice('/mail/hook/'.length), 'MAIL_HOOK_SECRET', setting, now())) {
        if (req.method === 'POST') record('auth_rejected', 'inbound');
        return new Response('not found', { status: 404 });
      }
      try {
        const response = await receive(req);
        record('delivery_accepted', 'inbound');
        if (credential(pathname.slice('/mail/hook/'.length), 'MAIL_HOOK_SECRET', setting, now()) === 'previous') record('previous_credential_used', 'inbound');
        return response;
      }
      catch (error) {
        if (error instanceof InvalidMail) {
          if (error.status === 401) record('auth_rejected', 'inbound');
          if (error.status === 507) record('inbox_full', 'inbound');
          return json({ error: error.message }, error.status);
        }
        record('storage_unavailable', 'inbound');
        return new Response(JSON.stringify({ error: 'Delivery could not be stored. Please retry.' }), { status: 503, headers: { ...noStore, 'Content-Type': 'application/json', 'Retry-After': '5' } });
      }
    }

    if (pathname === '/mail' || pathname === '/mail/') {
      const page = renderPage({ label: setting('MAIL_LABEL') || label, domain: setting('MAIL_DOMAIN'), signIn: { oidc: oidc.enabled(), password: passwordLogin } });
      // Only the reader's own script may run, here and in the message frame that inherits this policy.
      // Injected inline scripts are refused even if an HTML injection bug appears later.
      const script = createHash('sha256').update(/<script>([\s\S]*?)<\/script>/.exec(page)[1]).digest('base64');
      return new Response(page, {
        headers: {
          ...noStore,
          'Content-Type': 'text/html; charset=utf-8',
          // Messages are untrusted: they're shown as text, or as HTML in a sandboxed frame that inherits this policy,
          // so remote images, trackers and scripts in an email never load.
          'Content-Security-Policy': `default-src 'none'; script-src 'sha256-${script}'; style-src 'unsafe-inline'; connect-src 'self'; img-src data: blob:; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
          'Referrer-Policy': 'no-referrer',
        },
      });
    }

    if (pathname.startsWith('/mail/api/')) {
      const password = setting('MAIL_PASSWORD');
      let principal = { method: 'password', role: 'admin' };
      // A request with an Authorization header always takes the 0.3 password path; cookies are ignored there.
      if (oidc.enabled() && !req.headers.has('authorization')) {
        const result = await oidc.authenticate(req, record);
        if (result.response) return result.response;
        principal = result.principal;
      } else try {
        const reservation = await reserveAuthentication(store(), context, setting('MAIL_HOOK_SECRET') || password, now());
        if (reservation.retryAfter) {
          record('auth_throttled', 'reader');
          return Response.json({ error: 'Too many authentication attempts. Please retry later.' }, {
            status: 429, headers: { ...noStore, 'Retry-After': String(reservation.retryAfter) },
          });
        }
        const accepted = passwordLogin && credential((req.headers.get('authorization') ?? '').replace(/^Bearer /, ''), 'MAIL_PASSWORD', setting, now());
        if (!accepted) { record('auth_rejected', 'reader'); return json({ error: 'wrong password' }, 401); }
        await reservation.release();
        if (accepted === 'previous') record('previous_credential_used', 'reader');
      } catch {
        record('storage_unavailable', 'reader');
        return json({ error: 'Authentication storage is unavailable. Please retry.' }, 503);
      }
      const one = /^\/mail\/api\/messages\/([a-z0-9-]{10,40})$/.exec(pathname);
      const route = req.method + ' ' + (one ? 'message' : FIXED_ROUTES[pathname] ?? '');
      if (!permissions[route]) return json({ error: 'not found' }, 404);
      if (permissions[route] === 'admin' && principal.role !== 'admin') {
        record('access_denied', 'reader', { actor: principal.actor, reason: 'role' });
        return json({ error: 'Your role does not allow this action.' }, 403);
      }
      try {
        const s = store();
        if (route === 'GET session') return json(principal);
        if (route === 'GET messages') return json((await s.get('index', { type: 'json' })) ?? []);
        if (route === 'GET status') {
          const index = (await s.get('index', { type: 'json' })) ?? [];
          const inboundConfigured = !!setting('MAIL_HOOK_SECRET') && !same(password, setting('MAIL_HOOK_SECRET'));
          return json({ ready: inboundConfigured, storage: 'ok', inboundConfigured, label: setting('MAIL_LABEL') || label,
            domain: setting('MAIL_DOMAIN'), messageCount: index.length, latestReceivedAt: index[0]?.receivedAt ?? null });
        }
        if (route === 'GET message') {
          const item = await s.get(`msg/${one[1]}`, { type: 'json' });
          return item ? json(item) : json({ error: 'not found' }, 404);
        }
        if (route === 'DELETE message') {
          if (s.deleteMessage) await s.deleteMessage(one[1]);
          else {
            await s.delete(`msg/${one[1]}`);
            await updateIndex(s, (index) => index.filter((m) => m.id !== one[1]));
          }
          record('message_deleted', 'reader', { actor: principal.actor });
          return json({ ok: true });
        }
      } catch { record('storage_unavailable', 'reader'); return json({ error: 'Mailbox storage is unavailable. Please retry.' }, 503); }
    }
    return new Response('not found', { status: 404 });
  };

}

// Optional flood cap: once the list holds this many messages, new mail gets a 507, which Forward Email defers (421).
function messageCap(value) {
  if (!value) return 0;
  if (/^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 2000) return Number(value);
  console.error('MAIL_MAX_MESSAGES must be a whole number from 1 to 2000; inbound mail is not capped until it is.');
  return 0;
}

/** The live inbox and the static demonstration share the same reader UI. */
export function renderPage({ label = 'Evolve Inbox', domain = '', demoMessages = null, signIn = { oidc: false, password: true } } = {}) {
  const safeLabel = String(label).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const asScript = (value) => JSON.stringify(value).replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${safeLabel} · Inbox</title>
<style>
  :root { --bg: #fbf8f4; --surface: #fff; --text: #1d1915; --muted: #6f665d; --line: #e7dfd6; --accent: #d9480f; --good: #2b8a3e; --bad: #c92a2a; color-scheme: light; }
  @media (prefers-color-scheme: dark) { :root { --bg: #14110f; --surface: #1d1916; --text: #f3ede7; --muted: #a99d91; --line: #342d27; --accent: #ff7a3d; --good: #69db7c; --bad: #ff8787; color-scheme: dark; } }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, Segoe UI, sans-serif; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 16px; border-bottom: 1px solid var(--line); position: sticky; top: 0; background: var(--bg); z-index: 1; }
  h1 { font-size: 18px; margin: 0; }
  button, input { font: inherit; color: inherit; }
  button { border: 1px solid var(--line); background: var(--surface); border-radius: 999px; padding: 6px 14px; cursor: pointer; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  input { width: 100%; padding: 10px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); }
  .layout { display: grid; grid-template-columns: minmax(0, 1fr); max-width: 1200px; margin: 0 auto; }
  @media (min-width: 900px) { .layout { grid-template-columns: 380px minmax(0, 1fr); } .list { border-right: 1px solid var(--line); height: calc(100dvh - 57px); overflow: auto; } .reader { height: calc(100dvh - 57px); overflow: auto; } }
  .item { display: block; width: 100%; text-align: left; border: 0; border-bottom: 1px solid var(--line); border-radius: 0; padding: 12px 16px; background: none; }
  .item[aria-current="true"] { background: var(--surface); }
  .item strong { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .muted { color: var(--muted); font-size: 13px; }
  .reader { padding: 16px; }
  .meta { display: grid; gap: 2px; margin-bottom: 12px; overflow-wrap: anywhere; }
  .reader h2 { overflow-wrap: anywhere; }
  .tools { padding: 12px 16px; display: grid; gap: 8px; border-bottom: 1px solid var(--line); }
  .tools label { display: flex; gap: 8px; align-items: center; }
  input[type="checkbox"] { width: auto; }
  .notice { margin: 0; padding: 10px 16px; overflow-wrap: anywhere; }
  .notice:empty { display: none; }
  .item .muted { overflow-wrap: anywhere; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; border: 1px solid var(--line); margin-right: 4px; }
  .badge.good { color: var(--good); } .badge.bad { color: var(--bad); }
  pre { white-space: pre-wrap; word-break: break-word; font: inherit; background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 14px; }
  iframe { width: 100%; min-height: 70vh; border: 1px solid var(--line); border-radius: 12px; background: #fff; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .demo-notice { margin: 0; padding: 10px 16px; text-align: center; color: var(--muted); background: var(--surface); border-bottom: 1px solid var(--line); font-size: 13px; }
  button:disabled { cursor: default; opacity: .6; }
  .login { max-width: 360px; margin: 18vh auto; padding: 16px; display: grid; gap: 12px; }
  @media (max-width: 899px) { body.reading .list { display: none; } body:not(.reading) .reader { display: none; } }
</style>
</head>
<body>
<div id="app"></div>
<script>
const app = document.getElementById('app');
const demoMessages = ${asScript(demoMessages)};
const mailboxLabel = ${asScript(label)};
const mailDomain = ${asScript(domain)};
const signIn = ${asScript(signIn)};
let password = demoMessages ? '' : sessionStorage.getItem('mail-password') || '';
let who = null;
let messages = [];
let current = null;
let query = '';
let attachmentsOnly = false;
let notice = '';
let viewVersion = 0;
let loadVersion = 0;
let attachmentUrls = [];
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); for (const k of kids) n.append(k); return n; };
const when = (t) => new Date(t).toLocaleString();
const size = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
const releaseAttachments = () => { attachmentUrls.forEach((url) => URL.revokeObjectURL(url)); attachmentUrls = []; };
function announce(message) {
  notice = message;
  const status = document.getElementById('mail-notice');
  if (status) status.textContent = message;
}
function report(error) {
  if (!['unauthorized', 'superseded'].includes(error.message)) announce(error.message || 'The request failed. Please retry.');
}
function back() {
  viewVersion++;
  current = null;
  releaseAttachments();
  document.body.classList.remove('reading');
  render();
}

async function api(path, init = {}) {
  if (demoMessages) {
    if (init.method && init.method !== 'GET') throw new Error('This demonstration is read only.');
    if (path === 'messages') return structuredClone(demoMessages.map((m) => ({ ...m, attachments: m.attachments.length })));
    const message = demoMessages.find((m) => path === 'messages/' + m.id);
    if (!message) throw new Error('Message not found.');
    return structuredClone(message);
  }
  const requestPassword = password;
  let res;
  // Signed in through the identity provider, the HttpOnly session cookie authenticates instead of a password.
  try { res = await fetch('/mail/api/' + path, { ...init, headers: requestPassword ? { Authorization: 'Bearer ' + requestPassword } : {}, signal: AbortSignal.timeout(15000) }); }
  catch { throw new Error('Couldn’t reach the inbox. Check your connection and try again.'); }
  if (password !== requestPassword) throw new Error('superseded');
  if (res.status === 401) { sessionStorage.removeItem('mail-password'); password = ''; login(requestPassword ? 'That password didn’t work.' : 'Your session has ended. Sign in again.'); throw new Error('unauthorized'); }
  let data;
  try { data = await res.json(); } catch { throw new Error('The server returned an unexpected response. Please retry.'); }
  if (!res.ok) throw new Error(data.error || 'The request failed. Please retry.');
  return data;
}

function login(problem) {
  viewVersion++;
  loadVersion++;
  current = null;
  messages = [];
  query = '';
  attachmentsOnly = false;
  notice = '';
  who = null;
  releaseAttachments();
  document.body.classList.remove('reading');
  const input = el('input', { type: 'password', placeholder: 'Password', ariaLabel: 'Inbox password', autocomplete: 'current-password', required: true });
  const form = el('form', { className: 'login' }, el('h1', { textContent: mailboxLabel + ' inbox' }),
    ...(signIn.oidc ? [el('button', { className: 'primary', type: 'button', textContent: 'Sign in with your organization', onclick: () => location.assign('/mail/auth/login') })] : []),
    ...(signIn.password ? [input, el('button', { className: signIn.oidc ? '' : 'primary', type: 'submit', textContent: 'Open inbox' })]
      : signIn.oidc ? [] : [el('p', { className: 'muted', textContent: 'Sign-in is turned off for this inbox.' })]),
    el('p', { id: 'mail-notice', className: 'muted notice', role: 'status', ariaLive: 'polite' }));
  if (problem) form.append(el('p', { className: 'muted', textContent: problem }));
  form.onsubmit = (e) => { e.preventDefault(); password = input.value; sessionStorage.setItem('mail-password', password); load(); };
  app.replaceChildren(form);
  (signIn.password ? input : form.querySelector('button'))?.focus();
}

async function signOut() {
  let res = null;
  try { res = await fetch('/mail/auth/logout', { method: 'POST', signal: AbortSignal.timeout(15000) }); } catch {}
  if (!res || !res.ok) return announce('Couldn’t sign out. Check your connection and try again.');
  login('You’re signed out of the inbox. Your organization account may still be signed in.');
}

// Only DMARC ties a pass to the From domain. SPF and DKIM can pass for any domain the sender controls, so their pass is not green.
const checkTitles = {
  spf: 'SPF checks the envelope sender domain, which can differ from the From address',
  dkim: 'DKIM checks the signing domain, which can differ from the From address',
  dmarc: 'DMARC passes only when SPF or DKIM passed for the From address domain',
};
function authBadges(auth) {
  return ['spf', 'dkim', 'dmarc'].map((k) => {
    const v = auth && auth[k];
    return el('span', { className: 'badge ' + (v === 'pass' ? (k === 'dmarc' ? 'good' : '') : v ? 'bad' : ''), textContent: k.toUpperCase() + ' ' + (v || 'n/a'), title: checkTitles[k] });
  });
}

async function open(id) {
  const version = ++viewVersion;
  announce('');
  releaseAttachments();
  current = id;
  document.body.classList.add('reading');
  render();
  const reader = document.querySelector('.reader');
  reader.replaceChildren(el('button', { textContent: '← Inbox', onclick: back }), el('p', { className: 'muted', textContent: 'Loading message…' }));
  try {
  const m = await api('messages/' + id);
  if (version !== viewVersion) return;
  const body = el('div');
  const showText = () => body.replaceChildren(el('pre', { textContent: m.text || '(no text)' }));
  const showHtml = () => {
    // A sandboxed frame with no scripts; it inherits this page's policy, so remote images and trackers don't load.
    const frame = el('iframe', { sandbox: '', title: 'Message' });
    frame.srcdoc = '<meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;; img-src data: blob:;">' + m.html;
    body.replaceChildren(frame);
  };
  const toggles = el('div', { className: 'row' });
  if (m.html) toggles.append(el('button', { textContent: 'Formatted', onclick: showHtml }), el('button', { textContent: 'Plain text', onclick: showText }));
  const atts = el('div', { className: 'row' });
  for (const a of m.attachments || []) {
    const bytes = Uint8Array.from(atob(a.data || ''), (c) => c.charCodeAt(0));
    // Never use the sender's content type: a blob: URL opened in a tab renders in this origin, so text/html or SVG
    // from an email could run script here. Octet-stream is always downloaded; the filename keeps its extension.
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    attachmentUrls.push(url);
    atts.append(el('a', { href: url, download: a.filename, textContent: '📎 ' + a.filename + ' (' + size(a.size || bytes.length) + ')' }));
  }
  reader.replaceChildren(
    el('div', { className: 'row' },
      el('button', { textContent: '← Inbox', onclick: back }),
      who && who.role !== 'admin' ? '' : el('button', { textContent: 'Delete', disabled: !!demoMessages, title: demoMessages ? 'Read-only demonstration' : '', onclick: async (event) => {
        if (!confirm('Delete this message?')) return;
        const button = event.currentTarget;
        button.disabled = true;
        try {
          await api('messages/' + id, { method: 'DELETE' });
          if (version !== viewVersion) return;
          messages = messages.filter((message) => message.id !== id);
          back();
          announce('Message deleted.');
          await load();
        } catch (error) { report(error); }
        finally { button.disabled = false; }
      } })),
    el('h2', { textContent: m.subject }),
    el('div', { className: 'meta' },
      el('span', { textContent: 'From: ' + m.from }),
      el('span', { textContent: 'To: ' + ((m.recipients && m.recipients.join(', ')) || m.to) }),
      m.cc ? el('span', { textContent: 'Cc: ' + m.cc }) : '',
      m.replyTo ? el('span', { textContent: 'Reply to: ' + m.replyTo }) : '',
      el('span', { className: 'muted', textContent: when(m.receivedAt) }),
      el('div', {}, ...authBadges(m.auth))),
    atts, toggles, body);
  m.html ? showHtml() : showText();
  } catch (error) {
    if (version !== viewVersion) return;
    reader.replaceChildren(el('button', { textContent: '← Inbox', onclick: back }), el('p', { textContent: 'Couldn’t open this message.' }), el('button', { textContent: 'Try again', onclick: () => open(id) }));
    report(error);
  }
}

function renderList(list = document.querySelector('.message-list')) {
  if (!list) return;
  const terms = query.toLocaleLowerCase().trim().split(/\\s+/).filter(Boolean);
  const filtered = messages.filter((m) => (!attachmentsOnly || m.attachments > 0) && terms.every((term) => [m.subject, m.from, m.to, m.preview].join(' ').toLocaleLowerCase().includes(term)));
  list.replaceChildren();
  if (!filtered.length) list.append(el('p', { className: 'muted', style: 'padding:16px', textContent: messages.length ? 'No messages match your search.' : 'No mail yet. ' + (mailDomain ? 'Configure forwarding for ' + mailDomain + ', then send a message from another account.' : 'Configure your domain’s forwarding, then send a message from another account.') }));
  for (const m of filtered) {
    list.append(el('button', { className: 'item', onclick: () => open(m.id), ariaCurrent: String(m.id === current) },
      el('strong', { textContent: m.subject }),
      el('span', { className: 'muted', textContent: m.from + ' → ' + m.to }), el('br'),
      el('span', { className: 'muted', textContent: when(m.receivedAt) + (m.attachments ? ' · 📎' + m.attachments : '') }), el('br'),
      el('span', { className: 'muted', textContent: m.preview })));
  }
  const count = document.getElementById('search-count');
  if (count) count.textContent = filtered.length + ' of ' + messages.length + ' messages';
}

function render() {
  const search = el('input', { type: 'search', placeholder: 'Search mail', ariaLabel: 'Search mail', value: query, oninput: (event) => { query = event.target.value; renderList(); } });
  const filter = el('input', { type: 'checkbox', checked: attachmentsOnly, onchange: (event) => { attachmentsOnly = event.target.checked; renderList(); } });
  const list = el('div', { className: 'list' }, el('div', { className: 'tools' }, search,
    el('label', { className: 'muted' }, filter, 'Has attachments'), el('span', { id: 'search-count', className: 'muted', role: 'status', ariaLive: 'polite' })), el('div', { className: 'message-list' }));
  const reader = document.querySelector('.reader') || el('div', { className: 'reader' });
  if (!current) reader.replaceChildren(el('p', { className: 'muted', textContent: 'Select a message to read it.' }));
  const header = el('header', {}, el('h1', { textContent: (demoMessages ? 'Evolve Inbox · Demo' : mailboxLabel + ' inbox') + ' (' + messages.length + ')' }),
    el('div', { className: 'row' }, ...(who ? [el('span', { className: 'muted', textContent: (who.name || 'Signed in') + ' · ' + who.role })] : []),
      el('button', { textContent: 'Refresh', onclick: load }),
      ...(!demoMessages && (!who || who.role === 'admin') ? [el('button', { textContent: 'Setup status', onclick: async () => {
        try { const status = await api('status'); announce(status.ready ? 'Storage is available and an independent webhook secret is configured. ' + status.messageCount + ' messages listed. Send a real message to confirm delivery.' : 'Set MAIL_HOOK_SECRET to a different secret from MAIL_PASSWORD in Netlify, then redeploy.'); }
        catch (error) { report(error); }
      } })] : []),
      who ? el('button', { textContent: 'Sign out', onclick: signOut })
        : el('button', { textContent: demoMessages ? 'Read-only demo' : 'Lock', disabled: !!demoMessages, onclick: () => { sessionStorage.removeItem('mail-password'); password = ''; login(); } })));
  app.replaceChildren(header, ...(demoMessages ? [el('p', { className: 'demo-notice', textContent: 'Fictional messages for this public demo. No connection to the EvolveTech mailbox.' })] : []), el('p', { id: 'mail-notice', className: 'notice muted', role: 'status', ariaLive: 'polite', textContent: notice }), el('div', { className: 'layout' }, list, reader));
  renderList();
}

async function load() {
  if (!password && !who && !demoMessages) return login();
  const version = ++loadVersion;
  try {
    const next = await api('messages');
    if (version !== loadVersion) return;
    if (!Array.isArray(next)) throw new Error('The server returned an unexpected inbox list. Please retry.');
    messages = next;
    if (current && !messages.some((m) => m.id === current)) back();
    render();
    if (demoMessages && !current && messages.length) await open(messages[0].id);
  } catch (error) { if (version === loadVersion) report(error); }
}

async function start() {
  const outcome = new URLSearchParams(location.search).get('signin');
  if (outcome) history.replaceState(null, '', location.pathname);
  if (signIn.oidc && !password && !demoMessages) {
    try {
      const res = await fetch('/mail/api/session', { signal: AbortSignal.timeout(15000) });
      if (res.ok) who = await res.json();
    } catch {}
  }
  if (!who && outcome === 'denied') return login('Your account isn’t in a group that can open this inbox. Ask an inbox administrator for access.');
  if (!who && outcome === 'failed') return login('Sign-in didn’t complete. Please try again.');
  load();
}
start();
setInterval(() => { if ((password || who) && !current) load(); }, 30000);
</script>
</body>
</html>`;
}
