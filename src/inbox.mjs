import { same, credential, reserveAuthentication, auditEvent, json, noStore, ownOrigin, readerOrigins } from './security.mjs';
// Evolve Inbox: receive Forward Email webhooks, store messages in Netlify Blobs, and read them at /mail.
// Server-only settings: MAIL_HOOK_SECRET and MAIL_PASSWORD; optional MAIL_HOOK_SIGNING_KEY, MAIL_OIDC_* (docs/auth-oidc.md)
// and MAIL_SEND_* for sending with the sender's own provider key (src/outgoing.mjs).
// No credentials or real messages belong in this source.
import { createHash } from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { InvalidMail, readIncoming } from './incoming.mjs';
import { metadata, updateIndex, writeJSON } from './mail-store.mjs';
import { createOidc } from './oidc.mjs';
import { addressesIn, alignedDomain, createSender, replyAddresses, sendSettings } from './outgoing.mjs';

/** The reader contract this server implements (docs/evolve-mail-1.md), and its own release. */
export const API = 'evolve-mail/1', VERSION = '0.4.0';

// Least privilege per API route. The shared password and IdP admins hold 'admin', which includes 'reader'.
const FIXED_ROUTES = { '/mail/api/messages': 'messages', '/mail/api/status': 'status', '/mail/api/session': 'session', '/mail/api/sent': 'sent', '/mail/api/send': 'send' };
const permissions = { 'GET session': 'reader', 'GET messages': 'reader', 'GET message': 'reader', 'DELETE message': 'admin', 'GET status': 'admin',
  'GET sent': 'reader', 'GET sent-message': 'reader', 'POST send': 'admin' };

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
  const sender = createSender({ store, setting, now, fetch });
  async function receive(req) {
    let item = await readIncoming(req, setting('MAIL_HOOK_SIGNING_KEY'));
    const s = store();
    // The copy of a message this inbox sent goes to Sent, never the inbox list.
    if (await sender.claimCopy(s, item)) return new Response('ok', { headers: noStore });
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

  const handle = async (req, context = {}) => {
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
          // Trusted Types: the only HTML the script writes goes through its mail-frame policy into the sandboxed frame.
          'Content-Security-Policy': `default-src 'none'; script-src 'sha256-${script}'; style-src 'unsafe-inline'; connect-src 'self'; img-src data: blob:; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types mail-frame`,
          'Referrer-Policy': 'no-referrer',
        },
      });
    }

    // Discovery for readers on any origin: what this server speaks and which optional parts are on. No mail, no settings.
    if (pathname === '/mail/api/info' && req.method === 'GET') {
      const send = sendSettings(setting);
      return json({ api: API, software: 'evolve-inbox', version: VERSION, features: [
        'cursor', 'sent', ...(send && !send.invalid ? ['send'] : []), ...(oidc.enabled() ? ['oidc'] : []), ...(passwordLogin ? ['password'] : [])] });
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
        return json({ error: 'Authentication storage is unavailable. Please retry.' }, 503, { 'Retry-After': '5' });
      }
      const one = /^\/mail\/api\/messages\/([a-z0-9-]{10,40})$/.exec(pathname);
      const sentOne = /^\/mail\/api\/sent\/(sent-[0-9a-f]{24})$/.exec(pathname);
      const route = req.method + ' ' + (one ? 'message' : sentOne ? 'sent-message' : FIXED_ROUTES[pathname] ?? '');
      if (!permissions[route]) return json({ error: 'not found' }, 404);
      if (permissions[route] === 'admin' && principal.role !== 'admin') {
        record('access_denied', 'reader', { actor: principal.actor, reason: 'role' });
        return json({ error: 'Your role does not allow this action.' }, 403);
      }
      try {
        const s = store();
        if (route === 'GET session') return json(principal);
        if (route === 'GET messages') {
          const index = (await s.get('index', { type: 'json' })) ?? [];
          const query = new URL(req.url).searchParams;
          return json(query.has('before') || query.has('limit') ? page(index, query.get('before'), query.get('limit')) : index);
        }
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
        if (route === 'GET sent') return json(await sender.list(s));
        if (route === 'GET sent-message') {
          const item = await sender.get(s, sentOne[1]);
          return item ? json(item) : json({ error: 'not found' }, 404);
        }
        if (route === 'POST send') return await sender.send(req, principal, record);
      } catch (error) {
        if (error instanceof InvalidMail) return json({ error: error.message }, error.status);
        record('storage_unavailable', 'reader');
        return json({ error: 'Mailbox storage is unavailable. Please retry.' }, 503, { 'Retry-After': '5' });
      }
    }
    return new Response('not found', { status: 404 });
  };

  // Reader pages on origins the owner listed in MAIL_READER_ORIGINS may call the API. They sign in with the password in
  // each request: answers never allow credentials, and a request from such a page without an Authorization header is
  // refused before any cookie is read. Other origins can read only the public discovery answer; everything else is
  // handled exactly as before, with no CORS headers.
  let warned = null;
  return async (req, context = {}) => {
    const origin = req.headers.get('origin');
    const path = new URL(req.url).pathname;
    if (!origin || !path.startsWith('/mail/api/') || ownOrigin(req, origin, setting)) return handle(req, context);
    const readerSetting = setting('MAIL_READER_ORIGINS');
    const readers = readerOrigins(readerSetting);
    // Once per value: any page can make cross-origin requests, so a line per request would let it flood the log.
    if (!readers && warned !== readerSetting) {
      warned = readerSetting;
      console.error('MAIL_READER_ORIGINS must list exact https origins, such as https://reader.example.com; readers on other origins are off until it does.');
    }
    const listed = !!readers?.includes(origin);
    // Discovery is public, so a reader can tell an inbox that does not list its origin from one it cannot reach.
    if (path === '/mail/api/info' && req.method === 'GET') return cors(await handle(req, context), listed ? origin : '*');
    if (!listed) return handle(req, context);
    if (req.method === 'OPTIONS') return cors(new Response(null, { status: 204, headers: noStore }), origin, PREFLIGHT);
    if (!req.headers.has('authorization')) return cors(json({ error: 'unauthorized' }, 401), origin);
    return cors(await handle(req, context), origin);
  };
}

const PREFLIGHT = { 'Access-Control-Allow-Methods': 'GET, POST, DELETE', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '600' };
function cors(response, origin, extra = {}) {
  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', origin);
  headers.append('Vary', 'Origin');
  headers.set('Access-Control-Expose-Headers', 'Retry-After');
  for (const [name, value] of Object.entries(extra)) headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

// Cursor paging (feature "cursor"). A cursor names the last message of a page by time and ID, so a message deleted
// between pages skips nothing. The order is fixed here, newest first, whatever order the store returns.
const newest = (a, b) => b.receivedAt - a.receivedAt || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0);
function page(index, before, limit) {
  const size = limit === null ? 100 : /^\d{1,3}$/.test(limit) && Number(limit) >= 1 && Number(limit) <= 500 ? Number(limit) : 0;
  if (!size) throw new InvalidMail('limit must be a whole number from 1 to 500.');
  let rest = [...index].sort(newest);
  if (before !== null) {
    const cursor = /^(\d{1,16})\.([a-z0-9-]{1,64})$/.exec(before);
    if (!cursor) throw new InvalidMail('before must be the next value from a previous page.');
    const last = { receivedAt: Number(cursor[1]), id: cursor[2] };
    rest = rest.filter((m) => newest(last, m) < 0);
  }
  const messages = rest.slice(0, size);
  return { messages, next: rest.length > size ? messages.at(-1).receivedAt + '.' + messages.at(-1).id : null };
}

// Optional flood cap: once the list holds this many messages, new mail gets a 507, which Forward Email defers (421).
function messageCap(value) {
  if (!value) return 0;
  if (/^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 2000) return Number(value);
  console.error('MAIL_MAX_MESSAGES must be a whole number from 1 to 2000; inbound mail is not capped until it is.');
  return 0;
}

/** The live inbox and the static demonstration share the same reader UI. */
export function renderPage({ label = 'Evolve Inbox', domain = '', demoMessages = null, signIn = { oidc: false, password: true }, remote = false } = {}) {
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
  button, input, textarea { font: inherit; color: inherit; }
  button { border: 1px solid var(--line); background: var(--surface); border-radius: 999px; padding: 6px 14px; cursor: pointer; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  button[aria-pressed="true"] { background: var(--text); border-color: var(--text); color: var(--bg); }
  input, textarea { width: 100%; padding: 10px 12px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); }
  textarea { resize: vertical; }
  .compose { display: grid; gap: 10px; max-width: 760px; }
  .field { display: grid; gap: 4px; }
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
  /* On a touch screen the attachment filter's whole row is a thumb-sized target. */
  @media (pointer: coarse) { .tools label { min-height: 44px; } .tools input[type="checkbox"] { width: 22px; height: 22px; } }
  .notice { margin: 0; padding: 10px 16px; overflow-wrap: anywhere; }
  .notice:empty { display: none; }
  .item .muted { overflow-wrap: anywhere; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  .item:focus-visible { outline-width: 3px; outline-offset: -3px; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; border: 1px solid var(--line); margin-right: 4px; }
  .badge.good { color: var(--good); } .badge.bad { color: var(--bad); }
  /* The sender check line is boxed, with an icon: mail can show any text outside its frame, but not this. Each outcome has
     its own icon and border, not only its own colour. */
  .verdict { display: flex; gap: 8px; align-items: flex-start; margin: 6px 0 4px; padding: 8px 10px; border: 2px solid var(--line); border-radius: 6px; background: var(--surface); }
  .verdict svg { flex: none; width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .verdict.good { border-color: var(--good); } .verdict.good svg { color: var(--good); }
  .verdict.unknown { border-style: dashed; border-color: var(--muted); } .verdict.unknown svg { color: var(--muted); }
  .verdict.bad { border-width: 3px; border-color: var(--bad); color: var(--bad); font-weight: 600; }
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
// The page's one Trusted Types policy. It is used only for the sandboxed message frame, and what it returns always starts
// with that frame's own restrictive policy. Browsers without Trusted Types get the same function.
const frameHtml = { createHTML: (html) => '<meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;; img-src data: blob:;">' + html };
const mailFrame = window.trustedTypes ? trustedTypes.createPolicy('mail-frame', frameHtml) : frameHtml;
const demoMessages = ${asScript(demoMessages)};
const mailboxLabel = ${asScript(label)};
const mailDomain = ${asScript(domain)};
const signIn = ${asScript(signIn)};
// remote: a reader page served apart from any inbox, which opens an inbox by address (evolve-mail/1). It keeps the
// address for this tab and the password only in memory, and never sends cookies.
const remote = ${asScript(remote)};
let password = demoMessages || remote ? '' : sessionStorage.getItem('mail-password') || '';
let apiBase = '/mail/api/';
let nodeAddress = remote ? sessionStorage.getItem('mail-node') || '' : '';
let features = null;
let older = null;
let who = null;
let messages = [];
let current = null;
let query = '';
let attachmentsOnly = false;
let notice = '';
let viewVersion = 0;
let loadVersion = 0;
let attachmentUrls = [];
let view = 'inbox';
let sending = null;
let sent = [];
let draft = null;
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); for (const k of kids) n.append(k); return n; };
const when = (t) => new Date(t).toLocaleString();
// The inbox stores "(no subject)" for mail without one; mail from elsewhere may arrive with an empty subject, or one of
// only spaces.
const subjectOf = (m) => String(m.subject ?? '').trim() || '(no subject)';
// Text from mail shown in the page's own lines, such as a file or display name: control and format characters are
// dropped, since they can hide or reorder what follows (U+202E shows "gpj.exe" as "exe.jpg"), and runs of space become one.
const clean = (value) => String(value ?? '').replace(/\\p{Cf}+/gu, '').replace(/[\\s\\p{Cc}]+/gu, ' ').trim();
// A cleaned name, at most about 80 characters.
const shortName = (value, max = 80) => { const chars = [...(clean(value) || 'attachment')]; return chars.length > max ? chars.slice(0, max - 3).join('') + '...' : chars.join(''); };
const size = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
const releaseAttachments = () => { attachmentUrls.forEach((url) => URL.revokeObjectURL(url)); attachmentUrls = []; };
${addressesIn}
${replyAddresses}
${alignedDomain}
const canSend = () => !!(sending && sending.enabled) && (!who || who.role === 'admin');
const reSubject = (subject) => subject.trim().toLowerCase().startsWith('re:') ? subject.trim() : 'Re: ' + subject.trim();
const randomKey = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
const leaveDraft = () => { if (draft && !confirm('Discard this draft?')) return false; draft = null; return true; };
// Bring your own key: the Resend key lives only in this page's memory, never in browser storage, which other pages on
// the same origin could read. Reload, Lock or Forget key drops it.
let sendKey = '';
function announce(message) {
  notice = message;
  const status = document.getElementById('mail-notice');
  if (status) status.textContent = message;
}
function report(error) {
  if (!['unauthorized', 'superseded'].includes(error.message)) announce(error.message || 'The request failed. Please retry.');
}
// Opening and closing a message move focus only if the user has not moved it meanwhile: it is on nothing, in the
// reader, or on that message's row.
function focusFree(reader, id) {
  const active = document.activeElement;
  return !active || active === document.body || !!reader && reader.contains(active) || (id !== undefined && active.key === rowKey(id));
}
// Rows are keyed by their list and message, so an Inbox row and a Sent row with the same id are told apart.
const rowKey = (id) => view + ' ' + id;
const rowFor = (key) => [...document.querySelectorAll('.message-list .item')].find((row) => row.key === key);
function back() {
  const reader = document.querySelector('.reader');
  const was = reader && focusFree(reader) && current !== 'compose' ? current : null;
  viewVersion++;
  current = null;
  draft = null;
  releaseAttachments();
  document.body.classList.remove('reading');
  render();
  // Back on the list, keyboard users carry on from the message they had open.
  if (was !== null) rowFor(rowKey(was))?.focus();
}

async function api(path, init = {}) {
  if (demoMessages) {
    if (path === 'sent') return { enabled: true, from: 'Morgan <hello@example.com>', maxRecipients: 10, items: [] };
    if (path === 'send') return demoSend(JSON.parse(init.body));
    if (init.method && init.method !== 'GET') throw new Error('This demonstration is read only.');
    if (path === 'messages') return structuredClone(demoMessages.map((m) => ({ ...m, attachments: m.attachments.length })));
    const message = demoMessages.find((m) => path === 'messages/' + m.id);
    if (!message) throw new Error('Message not found.');
    return structuredClone(message);
  }
  const requestPassword = password;
  let res;
  // Signed in through the identity provider, the HttpOnly session cookie authenticates instead of a password.
  // Remote: no cookies, and no redirects, so the password goes only to the inbox that was named.
  try { res = await fetch(apiBase + path, { ...init, ...(remote ? { credentials: 'omit', redirect: 'error' } : {}), headers: { ...init.headers, ...(requestPassword ? { Authorization: 'Bearer ' + requestPassword } : {}) }, signal: AbortSignal.timeout(15000) }); }
  catch { throw new Error(remote ? 'Could not reach the inbox. Check your connection, and that the inbox lists ' + location.origin + ' in MAIL_READER_ORIGINS.' : 'Couldn’t reach the inbox. Check your connection and try again.'); }
  if (password !== requestPassword) throw new Error('superseded');
  if (res.status === 401) { sessionStorage.removeItem('mail-password'); password = ''; login(requestPassword ? 'That password didn’t work.' : 'Your session has ended. Sign in again.'); throw new Error('unauthorized'); }
  let data;
  try { data = await res.json(); } catch { throw new Error('The server returned an unexpected response. Please retry.'); }
  if (!res.ok) throw Object.assign(new Error(data.error || 'The request failed. Please retry.'), { data });
  return data;
}
const jsonPost = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

// The public demo shows the review step; Send only says that nothing was sent.
function demoSend(body) {
  if (!body.review) throw new Error('Nothing was sent. This demonstration never sends mail.');
  const list = (value) => [].concat(value || []).flatMap(addressesIn);
  const to = list(body.to);
  if (!to.length) throw new Error('Add at least one To address.');
  const parent = demoMessages.find((m) => m.id === body.inReplyTo);
  return { message: { from: 'Morgan <hello@example.com>', to, cc: list(body.cc), bcc: [], subject: body.subject, text: body.text, inReplyTo: body.inReplyTo || null, replyingTo: parent ? subjectOf(parent) : '' } };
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
  view = 'inbox';
  sending = null;
  sent = [];
  draft = null;
  sendKey = '';
  older = null;
  releaseAttachments();
  document.body.classList.remove('reading');
  const input = el('input', { type: 'password', placeholder: 'Password', ariaLabel: 'Inbox password', autocomplete: 'current-password', required: true });
  const address = el('input', { type: 'text', inputMode: 'url', placeholder: 'https://mail.example.com', ariaLabel: 'Inbox address', autocomplete: 'url', spellcheck: false, required: true, value: nodeAddress });
  const form = el('form', { className: 'login' }, el('h1', { textContent: remote ? 'Open an inbox' : mailboxLabel + ' inbox' }),
    ...(remote ? [address] : []),
    ...(signIn.oidc ? [el('button', { className: 'primary', type: 'button', textContent: 'Sign in with your organization', onclick: () => location.assign('/mail/auth/login') })] : []),
    ...(signIn.password ? [input, el('button', { className: signIn.oidc ? '' : 'primary', type: 'submit', textContent: 'Open inbox' })]
      : signIn.oidc ? [] : [el('p', { className: 'muted', textContent: 'Sign-in is turned off for this inbox.' })]),
    el('p', { id: 'mail-notice', className: 'muted notice', role: 'status', ariaLive: 'polite' }));
  if (problem) form.append(el('p', { className: 'muted', textContent: problem }));
  form.onsubmit = (e) => { e.preventDefault(); if (remote) return connect(address.value, input.value); password = input.value; sessionStorage.setItem('mail-password', password); load(); };
  app.replaceChildren(form);
  (remote && !address.value ? address : signIn.password ? input : form.querySelector('button'))?.focus();
}

// Open another inbox by address: ask what it speaks, then keep its address (never the password) for this tab.
async function connect(value, secret) {
  nodeAddress = value.trim();
  let base;
  try {
    const url = new URL(/^https?:\\/\\//i.test(nodeAddress) ? nodeAddress : 'https://' + nodeAddress);
    // http only on the loopback hosts the reader's connect-src lists (CSP has no syntax for IPv6 literals).
    if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) throw new Error('https only');
    base = url.origin + url.pathname.replace(/\\/+$/, '').replace(/\\/mail$/, '') + '/mail/api/';
  } catch { return login('Enter the inbox address, such as https://mail.example.com.'); }
  let res = null, info = null;
  try { res = await fetch(base + 'info', { credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(15000) }); } catch {}
  if (!res) return login('Could not reach an inbox at that address.');
  try { info = res.ok ? await res.json() : null; } catch {}
  // The password goes only to a server that names the contract.
  if (!info || info.api !== 'evolve-mail/1') return login('That address does not offer the evolve-mail/1 inbox API.');
  features = Array.isArray(info.features) ? info.features : [];
  // Identity-provider sign-in uses a cookie, which never crosses origins: such an inbox opens only at its own /mail.
  if (features.includes('oidc') && !features.includes('password')) return login('This inbox signs in only through its identity provider. Open it at ' + base.slice(0, -'api/'.length) + '.');
  apiBase = base;
  sessionStorage.setItem('mail-node', nodeAddress);
  password = secret;
  load();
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
// A host name in ASCII, so look-alike letters show as punycode (xn--...). '' for anything that is not only a host name.
function asciiDomain(domain) {
  try {
    // Nothing else may hide in the text: no port, path, query or user name.
    const url = new URL('http://' + domain);
    return url.href === 'http://' + url.hostname + '/' && /^[a-z0-9-]+(\\.[a-z0-9-]+)+$/.test(url.hostname) ? url.hostname : '';
  } catch { return ''; }
}
// The domain a signed DMARC pass ties this message to, in ASCII: that of its one parsed From address (alignedDomain), never
// text from a display name. '' when there is none, as for mail stored before addresses and the DMARC domain were recorded.
function confirmedDomain(m) {
  const auth = m && m.auth;
  return auth && auth.signed === true && auth.dmarc === 'pass' ? asciiDomain(alignedDomain(m)) : '';
}
// A display name can itself look like an address. When the From text holds an address-like part (an at sign, also a
// full-width one) that is none of the parsed From addresses, the parsed address comes first and the line says so. Mail
// stored before addresses were parsed shows its From text as it is.
function fromLine(m) {
  const shown = clean(m.from);
  const real = (m.addresses && Array.isArray(m.addresses.from) ? m.addresses.from : []).filter((a) => typeof a === 'string' && a);
  const ascii = (value) => value.replace(/[A-Z]+/g, (c) => c.toLowerCase());
  const known = new Set(real.map(ascii));
  const posing = (shown.match(/[^\\s<>"'(),;:]*[@\\uFE6B\\uFF20][^\\s<>"'(),;:]*/g) || []).some((part) => !known.has(ascii(part)));
  return real.length && posing ? 'From: ' + real.map(clean).join(', ') + ', with a name that shows another address: ' + shown : 'From: ' + shown;
}
// Without a webhook signature, anyone holding the hook URL could have written these results: nothing is green then. A
// DMARC pass is green only when it vouches for the From address's own domain.
function authBadges(m) {
  const auth = m.auth;
  const checks = ['spf', 'dkim', 'dmarc'];
  const signed = !!auth && auth.signed === true;
  const badges = checks.map((k) => {
    const v = auth && auth[k];
    return el('span', { className: 'badge ' + (v === 'pass' ? (k === 'dmarc' && confirmedDomain(m) ? 'good' : '') : v ? 'bad' : ''), textContent: k.toUpperCase() + ' ' + (v || 'n/a'), title: checkTitles[k] });
  });
  if (!signed && checks.some((k) => auth && auth[k])) badges.push(el('span', { className: 'muted', textContent: 'reported, unsigned',
    title: 'The delivery carried no webhook signature, so these results are not verified. Setting MAIL_HOOK_SIGNING_KEY makes deliveries signed.' }));
  return badges;
}
// What the checks mean, in plain words, above the badges. A pass names the domain it vouches for, which says nothing about
// whether the sender can be trusted. A reported DMARC fail warns, signed or not.
function authVerdict(m) {
  const failed = !!m.auth && m.auth.dmarc === 'fail';
  const domain = confirmedDomain(m);
  const [kind, text, ...paths] = failed
    ? ['bad', 'Sender check failed: this message may not be from who it says. Do not open its links or attachments or reply until you have checked with the sender another way.',
      'M10 2.5 18.5 17.5H1.5Z', 'M10 8v4', 'M10 14.5v.5']
    : domain ? ['good', 'Sender check passed: this message came from ' + domain + '. That alone does not mean the sender can be trusted.',
      'M10 1.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17Z', 'M6 10.5l3 3l5-6']
      : ['unknown', 'Sender not confirmed: the checks do not show that this message came from the domain in its From address. Be careful with its links and attachments.',
        'M10 1.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17Z', 'M7.5 7.5a2.5 2.5 0 1 1 3.4 2.3c-.6.3-.9.8-.9 1.5v.5', 'M10 14.5v.5'];
  // A check mark in a circle, a question mark in a circle or a warning triangle. The words say it all to a screen reader.
  const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  icon.setAttribute('viewBox', '0 0 20 20');
  icon.setAttribute('aria-hidden', 'true');
  for (const d of paths) { const path = document.createElementNS('http://www.w3.org/2000/svg', 'path'); path.setAttribute('d', d); icon.append(path); }
  return el('p', { className: 'verdict ' + kind }, icon, el('span', { textContent: text }));
}

async function open(id, moveFocus = true) {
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
  const showText = () => { body.replaceChildren(el('pre', { textContent: m.text || '(no text)' })); pressed(1); };
  const showHtml = () => {
    // A sandboxed frame with no scripts; it inherits this page's policy, so remote images and trackers don't load.
    const frame = el('iframe', { sandbox: '', title: 'Message' });
    frame.srcdoc = mailFrame.createHTML(m.html);
    body.replaceChildren(frame);
    pressed(0);
  };
  // The view buttons say which one is on.
  const views = m.html ? [el('button', { textContent: 'Formatted', onclick: showHtml }), el('button', { textContent: 'Plain text', onclick: showText })] : [];
  const pressed = (on) => views.forEach((button, i) => { button.ariaPressed = String(i === on); });
  const toggles = el('div', { className: 'row' }, ...views);
  // Focus can move to the heading; from there Tab reaches the attachments first, then the view buttons and the message.
  const heading = el('h2', { textContent: subjectOf(m), tabIndex: -1 });
  const atts = el('div', { className: 'row' });
  for (const a of m.attachments || []) {
    const bytes = Uint8Array.from(atob(a.data || ''), (c) => c.charCodeAt(0));
    // Never use the sender's content type: a blob: URL opened in a tab renders in this origin, so text/html or SVG
    // from an email could run script here. Octet-stream is always downloaded; the filename keeps its extension.
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    attachmentUrls.push(url);
    // The browser's own download notice may be easy to miss, so the status line says that the file is being saved.
    // The name is the sender's text: quoted, cleaned and cut short where the page shows it, and cleaned for saving.
    const name = shortName(a.filename);
    atts.append(el('a', { href: url, download: clean(a.filename) || 'attachment', textContent: '📎 ' + name + ' (' + size(a.size || bytes.length) + ')',
      onclick: () => announce('Saving "' + name + '" to your downloads.') }));
  }
  reader.replaceChildren(
    el('div', { className: 'row' },
      el('button', { textContent: '← Inbox', onclick: back }),
      canSend() ? el('button', { textContent: 'Reply', onclick: () => compose({ to: replyAddresses(m), subject: reSubject(subjectOf(m)), inReplyTo: m.id, replyingTo: subjectOf(m), origin: { list: 'inbox', id: m.id } }) }) : '',
      who && who.role !== 'admin' ? '' : el('button', { textContent: 'Delete', disabled: !!demoMessages, title: demoMessages ? 'Read-only demonstration' : '', onclick: async (event) => {
        if (!confirm('Delete this message?')) return;
        const button = event.currentTarget;
        button.disabled = true;
        try {
          await api('messages/' + id, { method: 'DELETE' });
          if (version !== viewVersion) return;
          // Focus goes on to the row that takes its place in the list as shown, which a search or filter may narrow. With
          // no row left to show, as when a search matched only this message, it goes to the search box.
          const rows = [...document.querySelectorAll('.message-list .item')];
          const at = rows.findIndex((row) => row.key === rowKey(id));
          const next = at < 0 ? null : (rows[at + 1] || rows[at - 1] || null);
          messages = messages.filter((message) => message.id !== id);
          back();
          if (focusFree(document.querySelector('.reader'))) (next ? rowFor(next.key) : document.querySelector('.tools input[type="search"]'))?.focus();
          announce('Message deleted.');
          await load();
        } catch (error) { report(error); }
        finally { button.disabled = false; }
      } })),
    heading,
    el('div', { className: 'meta' },
      el('span', { textContent: fromLine(m) }),
      el('span', { textContent: 'To: ' + clean((m.recipients && m.recipients.join(', ')) || m.to) }),
      m.cc ? el('span', { textContent: 'Cc: ' + clean(m.cc) }) : '',
      m.replyTo ? el('span', { textContent: 'Reply to: ' + clean(m.replyTo) }) : '',
      el('span', { className: 'muted', textContent: when(m.receivedAt) }),
      authVerdict(m),
      el('div', {}, ...authBadges(m))),
    atts, toggles, body);
  m.html ? showHtml() : showText();
  if (moveFocus && focusFree(reader, id)) heading.focus();
  return true;
  } catch (error) {
    if (version !== viewVersion) return;
    reader.replaceChildren(el('button', { textContent: '← Inbox', onclick: back }), el('p', { textContent: 'Couldn’t open this message.' }), el('button', { textContent: 'Try again', onclick: () => open(id) }));
    report(error);
  }
}

function renderList(list = document.querySelector('.message-list')) {
  if (!list) return;
  const terms = query.toLocaleLowerCase().trim().split(/\\s+/).filter(Boolean);
  if (view === 'sent') return renderSent(list, terms);
  const filtered = messages.filter((m) => (!attachmentsOnly || m.attachments > 0) && terms.every((term) => [m.subject, m.from, m.to, m.preview].join(' ').toLocaleLowerCase().includes(term)));
  list.replaceChildren();
  if (!filtered.length) list.append(el('p', { className: 'muted', style: 'padding:16px', textContent: messages.length ? 'No messages match your search.' : 'No mail yet. ' + (mailDomain ? 'Configure forwarding for ' + mailDomain + ', then send a message from another account.' : 'Configure your domain’s forwarding, then send a message from another account.') }));
  for (const m of filtered) {
    list.append(el('button', { className: 'item', key: rowKey(m.id), onclick: () => leaveDraft() && open(m.id), ariaCurrent: String(m.id === current) },
      el('strong', { textContent: subjectOf(m) }),
      el('span', { className: 'muted', textContent: clean(m.from) + ' → ' + clean(m.to) }), el('br'),
      el('span', { className: 'muted', textContent: when(m.receivedAt) + (m.attachments ? ' · 📎' + m.attachments : '') }), el('br'),
      el('span', { className: 'muted', textContent: m.preview })));
  }
  if (older) list.append(el('button', { textContent: 'Load older messages', onclick: (event) => loadOlder(event.currentTarget) }));
  const count = document.getElementById('search-count');
  if (count) count.textContent = filtered.length + ' of ' + messages.length + ' messages';
}

// What a redraw puts focus back on: a message row by its message, any other control by its kind and words.
const placeOf = (node) => node.key || [node.tagName, node.type, node.ariaLabel || node.textContent].join(' ');
function render() {
  // Every redraw (Refresh, the 30-second poll, opening a message) rebuilds the page, so it carries over the reader's
  // place: the focused control, the caret in a text field and, while it shows the same list, how far the list is scrolled.
  const active = app.contains(document.activeElement) ? document.activeElement : null;
  const caret = active && [active.selectionStart, active.selectionEnd];
  const shown = document.querySelector('.list');
  const scrolled = shown && shown.view === view ? shown.scrollTop : 0;
  const search = el('input', { type: 'search', placeholder: 'Search mail', ariaLabel: 'Search mail', value: query, oninput: (event) => { query = event.target.value; renderList(); } });
  const filter = el('input', { type: 'checkbox', checked: attachmentsOnly, onchange: (event) => { attachmentsOnly = event.target.checked; renderList(); } });
  const list = el('div', { className: 'list', view }, el('div', { className: 'tools' }, search,
    view === 'sent' ? el('strong', { textContent: 'Sent mail' }) : el('label', { className: 'muted' }, filter, 'Has attachments'), el('span', { id: 'search-count', className: 'muted', role: 'status', ariaLive: 'polite' })), el('div', { className: 'message-list' }));
  const reader = document.querySelector('.reader') || el('div', { className: 'reader' });
  if (!current) reader.replaceChildren(el('p', { className: 'muted', textContent: 'Select a message to read it.' }));
  const header = el('header', {}, el('h1', { textContent: (demoMessages ? 'Evolve Inbox · Demo' : (remote ? new URL(apiBase).host : mailboxLabel) + ' inbox') + ' (' + messages.length + ')' }),
    el('div', { className: 'row' }, ...(who ? [el('span', { className: 'muted', textContent: (who.name || 'Signed in') + ' · ' + who.role })] : []),
      el('button', { textContent: 'Refresh', onclick: load }),
      ...(canSend() ? [el('button', { textContent: 'Compose', onclick: () => compose({}) })] : []),
      ...(sending && (sending.enabled || sent.length) ? [el('button', { textContent: view === 'sent' ? 'Inbox' : 'Sent', key: 'view', onclick: switchView })] : []),
      ...(!demoMessages && (!who || who.role === 'admin') ? [el('button', { textContent: 'Setup status', onclick: async () => {
        try { const status = await api('status'); announce(status.ready ? 'Storage is available and an independent webhook secret is configured. ' + status.messageCount + ' messages listed. Send a real message to confirm delivery.' : 'Set MAIL_HOOK_SECRET to a different secret from MAIL_PASSWORD in Netlify, then redeploy.'); }
        catch (error) { report(error); }
      } })] : []),
      who ? el('button', { textContent: 'Sign out', onclick: signOut })
        // The demo has nothing to lock: it says it is read only, as text rather than a button that cannot be pressed.
        : demoMessages ? el('span', { className: 'muted', textContent: 'Read-only demo' })
        : el('button', { textContent: 'Lock', onclick: () => { sessionStorage.removeItem('mail-password'); password = ''; login(); } })));
  app.replaceChildren(header, ...(demoMessages ? [el('p', { className: 'demo-notice', textContent: 'Fictional messages for this public demo. No connection to the EvolveTech mailbox.' })] : []), el('p', { id: 'mail-notice', className: 'notice muted', role: 'status', ariaLive: 'polite', textContent: notice }), el('div', { className: 'layout' }, list, reader));
  renderList();
  list.scrollTop = scrolled;
  if (!active || app.contains(document.activeElement)) return;
  const again = active.isConnected ? active : [...app.querySelectorAll('a, button, input')].find((node) => placeOf(node) === placeOf(active));
  again?.focus({ preventScroll: true });
  if (again && typeof caret[0] === 'number') again.setSelectionRange(caret[0], caret[1]);
}

async function loadSent() {
  try {
    const next = await api('sent');
    if (!next || !Array.isArray(next.items)) throw new Error('The server returned an unexpected sent list. Please retry.');
    sending = next;
    sent = next.items;
  } catch (error) { if (view === 'sent') report(error); }
}

function switchView() {
  if (!leaveDraft()) return;
  // An open message belongs to the list being left, so going back does not look for its row in the other list.
  current = null;
  view = view === 'sent' ? 'inbox' : 'sent';
  query = '';
  back();
  if (view === 'sent') loadSent().then(render);
}

const statusLabels = { sent: 'Sent', pending: 'Pending', unknown: 'Not confirmed', failed: 'Failed' };
// A copy without a webhook signature could have been posted by anyone holding the hook URL. It never changes the status,
// so the badge shows the provider's answer: green only when the provider, or a signed copy, confirmed the send.
const unsignedCopy = (m) => !!m.deliveredMessageId && !(m.auth && m.auth.signed === true);
function statusBadge(m) {
  return el('span', { className: 'badge ' + (m.status === 'sent' ? 'good' : m.status === 'failed' ? 'bad' : ''),
    textContent: (statusLabels[m.status] || 'Not confirmed') + (m.deliveredMessageId ? (unsignedCopy(m) ? ', unsigned copy received' : ', copy received') : '') });
}

function renderSent(list, terms) {
  const filtered = sent.filter((m) => terms.every((term) => [m.subject, m.to.join(' '), (m.cc || []).join(' '), m.status].join(' ').toLocaleLowerCase().includes(term)));
  list.replaceChildren();
  if (!filtered.length) list.append(el('p', { className: 'muted', style: 'padding:16px', textContent: sent.length ? 'No sent mail matches your search.' : 'Nothing sent yet.' }));
  for (const m of filtered) {
    list.append(el('button', { className: 'item', key: rowKey(m.id), onclick: () => leaveDraft() && openSent(m.id), ariaCurrent: String(m.id === current) },
      el('strong', { textContent: subjectOf(m) }),
      el('span', { className: 'muted', textContent: 'To: ' + m.to.concat(m.cc || []).join(', ') }), el('br'),
      el('span', { className: 'muted', textContent: when(m.createdAt) + ' ' }), statusBadge(m)));
  }
  const count = document.getElementById('search-count');
  if (count) count.textContent = filtered.length + ' of ' + sent.length + ' sent';
}

async function openSent(id) {
  const version = ++viewVersion;
  announce('');
  releaseAttachments();
  current = id;
  document.body.classList.add('reading');
  render();
  const reader = document.querySelector('.reader');
  const toList = () => el('button', { textContent: 'Back to sent', onclick: back });
  reader.replaceChildren(toList(), el('p', { className: 'muted', textContent: 'Loading message...' }));
  try {
    const m = await api('sent/' + id);
    if (version !== viewVersion) return;
    const names = (list) => (list || []).join(', ');
    const heading = el('h2', { textContent: subjectOf(m), tabIndex: -1 });
    reader.replaceChildren(
      el('div', { className: 'row' }, toList(), canSend() ? el('button', { textContent: 'Follow up', onclick: () => compose({ to: names(m.to), cc: names(m.cc),
        subject: reSubject(subjectOf(m)), inReplyTo: m.id, replyingTo: subjectOf(m), origin: { list: 'sent', id: m.id } }) }) : ''),
      heading,
      el('div', { className: 'meta' },
        el('span', { textContent: 'From: ' + m.from }),
        el('span', { textContent: 'To: ' + names(m.to) }),
        m.cc && m.cc.length ? el('span', { textContent: 'Cc: ' + names(m.cc) }) : '',
        m.bcc && m.bcc.length ? el('span', { textContent: 'Bcc: ' + names(m.bcc) }) : '',
        el('span', { className: 'muted', textContent: when(m.createdAt) + (m.provider ? ' via ' + m.provider : '') + (m.providerId ? ' (' + m.providerId + ')' : '') }),
        el('div', {}, statusBadge(m)),
        m.error ? el('span', { textContent: 'Error: ' + m.error }) : '',
        el('span', { className: 'muted', textContent: 'Message-ID: ' + m.messageId }),
        el('span', { className: 'muted', textContent: 'Delivered Message-ID: ' + (m.deliveredMessageId || 'not known yet') + (unsignedCopy(m) ? ' (unsigned)' : ''),
          title: unsignedCopy(m) ? 'From a Bcc copy without a webhook signature: anyone holding the hook URL could have posted it. Setting MAIL_HOOK_SIGNING_KEY makes copies signed.' : '' })),
      el('pre', { textContent: m.text || '' }));
    if (focusFree(reader, id)) heading.focus();
    return true;
  } catch (error) {
    if (version !== viewVersion) return;
    reader.replaceChildren(toList(), el('p', { textContent: 'This sent message could not be opened.' }), el('button', { textContent: 'Try again', onclick: () => openSent(id) }));
    report(error);
  }
}

// Cancel goes back to where the draft began: a reply to the message it answers, which the draft records with its list,
// with focus on Reply (Follow up for sent mail); a new message, or a reply whose message is no longer listed or no longer
// opens, to the list with focus on Compose.
async function cancelDraft() {
  const origin = draft && draft.origin;
  let opened = !!origin && (origin.list === 'sent' ? sent : messages).some((m) => m.id === origin.id);
  if (opened) {
    draft = null;
    const opening = (origin.list === 'sent' ? openSent : open)(origin.id);
    const version = viewVersion;
    opened = await opening;
    // Something else was opened or shown while the message loaded: focus belongs to that now.
    if (version !== viewVersion) return;
  }
  // The failed message's row may still be listed until the next refresh, so focus goes to Compose, not to that row.
  if (!opened) { current = null; back(); }
  const opener = !opened ? 'Compose' : origin.list === 'sent' ? 'Follow up' : 'Reply';
  if (focusFree(document.querySelector('.reader'))) [...app.querySelectorAll('button')].find((button) => button.textContent === opener)?.focus();
}

function compose(fields) {
  if (!leaveDraft()) return;
  viewVersion++;
  releaseAttachments();
  announce('');
  draft = Object.assign({ to: '', cc: '', subject: '', text: '', inReplyTo: null, replyingTo: '' }, fields);
  current = 'compose';
  document.body.classList.add('reading');
  render();
  showDraft();
}

function showDraft() {
  const reader = document.querySelector('.reader');
  const field = (label, input) => el('label', { className: 'field' }, el('span', { textContent: label }), input);
  const to = el('input', { value: draft.to, autocomplete: 'off', spellcheck: false });
  const cc = el('input', { value: draft.cc, autocomplete: 'off', spellcheck: false });
  const subject = el('input', { value: draft.subject, maxLength: 300 });
  const text = el('textarea', { value: draft.text, rows: 14 });
  const submit = el('button', { className: 'primary', type: 'submit', textContent: 'Review' });
  const form = el('form', { className: 'compose' },
    el('div', { className: 'row' }, el('button', { type: 'button', textContent: 'Cancel', onclick: cancelDraft })),
    el('h2', { textContent: draft.inReplyTo ? 'Reply' : 'New message' }),
    draft.replyingTo ? el('p', { className: 'muted', textContent: 'Replying to: ' + draft.replyingTo }) : '',
    el('p', { className: 'muted', textContent: 'From: ' + sending.from + '. Plain text only. Separate addresses with commas, up to ' + sending.maxRecipients + ' in To and Cc together.' }),
    field('To', to), field('Cc', cc), field('Subject', subject), field('Message', text), el('div', { className: 'row' }, submit));
  form.onsubmit = async (event) => {
    event.preventDefault();
    Object.assign(draft, { to: to.value, cc: cc.value, subject: subject.value, text: text.value });
    const version = viewVersion;
    submit.disabled = true;
    try {
      const result = await jsonPost('send', { review: true, to: draft.to, cc: draft.cc, subject: draft.subject, text: draft.text, inReplyTo: draft.inReplyTo });
      if (version === viewVersion && draft) review(result.message);
    } catch (error) { report(error); }
    finally { submit.disabled = false; }
  };
  reader.replaceChildren(form);
  (draft.to ? text : to).focus();
}

// Step two shows exactly what the server will send. One key per reviewed message: repeating Send after an error the
// server may not have seen returns the first result instead of sending twice.
function review(message) {
  let key = randomKey();
  const reader = document.querySelector('.reader');
  const heading = el('h2', { textContent: 'Review before sending', tabIndex: -1 });
  const keyInput = el('input', { type: 'password', autocomplete: 'off', spellcheck: false, placeholder: 're_...' });
  const keyArea = el('div', { className: 'compose' });
  const showKey = () => {
    if (demoMessages) return keyArea.replaceChildren(el('p', { className: 'muted', textContent: 'This is a demonstration: Send never sends anything.' }));
    keyArea.replaceChildren(...(sendKey ? [el('p', { className: 'row muted' }, 'Sending with the Resend key you entered. It is kept only while this page is open.',
      el('button', { type: 'button', textContent: 'Forget key', onclick: () => { sendKey = ''; showKey(); announce('The Resend key was removed from this page.'); } }))]
      : [el('label', { className: 'field' }, el('span', { textContent: 'Your Resend API key' }), keyInput),
        el('p', { className: 'muted' }, 'Send with your own Resend account. Create a sending-only key for your domain at ',
          el('a', { href: 'https://resend.com/api-keys', target: '_blank', rel: 'noopener noreferrer', textContent: 'resend.com/api-keys' }),
          '. The key is kept only while this page is open. It goes to your inbox server with each send and is never stored there.')]));
  };
  const edit = el('button', { textContent: 'Edit', onclick: showDraft });
  const sendButton = el('button', { className: 'primary', textContent: 'Send', onclick: async () => {
    const credential = demoMessages ? '' : sendKey || keyInput.value.trim();
    if (!demoMessages && !/^re_[A-Za-z0-9_-]{8,250}$/.test(credential)) {
      sendKey = '';
      showKey();
      announce('Paste your Resend API key. It starts with re_.');
      return keyInput.focus();
    }
    sendButton.disabled = edit.disabled = true;
    try {
      const result = await jsonPost('send', { key, credentials: { resend: credential }, to: message.to, cc: message.cc, subject: message.subject, text: message.text, inReplyTo: message.inReplyTo });
      // Still being sent, or its result was not saved: stay here, so Send asks again with the same key.
      if (result.record.status === 'pending') return announce(result.notice);
      sendKey = credential;
      draft = null;
      view = 'sent';
      await loadSent();
      await openSent(result.record.id);
      announce(result.notice || (result.duplicate ? 'This message was already sent.' : 'Sent.'));
    } catch (error) {
      // The provider refused it and that is recorded, so nothing was sent: a corrected attempt gets a new key. After any
      // other error the key stays, so sending again returns or completes the first attempt.
      if (error.data && error.data.record && error.data.record.status === 'failed') key = randomKey();
      report(error);
    } finally { sendButton.disabled = edit.disabled = false; }
  } });
  reader.replaceChildren(heading,
    el('div', { className: 'meta' },
      el('span', { textContent: 'From: ' + message.from }),
      el('span', { textContent: 'To: ' + message.to.join(', ') }),
      el('span', { textContent: 'Cc: ' + (message.cc.join(', ') || 'none') }),
      message.bcc.length ? el('span', { className: 'muted', textContent: 'Bcc: ' + message.bcc.join(', ') + ' (your own copy, which records the delivered Message-ID)' }) : '',
      el('span', { textContent: 'Subject: ' + message.subject }),
      message.replyingTo ? el('span', { className: 'muted', textContent: 'In reply to: ' + message.replyingTo }) : ''),
    el('pre', { textContent: message.text }), keyArea, el('div', { className: 'row' }, sendButton, edit));
  showKey();
  heading.focus();
}

async function load() {
  if (!password && !who && !demoMessages) return login();
  const version = ++loadVersion;
  try {
    // With cursor paging, a refresh keeps as many messages as are shown, up to 500.
    const paged = !!(features && features.includes('cursor'));
    const next = await api(paged ? 'messages?limit=' + Math.min(500, Math.max(100, messages.length)) : 'messages');
    if (version !== loadVersion) return;
    const list = paged ? next && next.messages : next;
    if (!Array.isArray(list)) throw new Error('The server returned an unexpected inbox list. Please retry.');
    messages = list;
    older = paged ? next.next || null : null;
    if (sending === null || view === 'sent') await loadSent();
    if (version !== loadVersion) return;
    if (current && current !== 'compose' && !(view === 'sent' ? sent : messages).some((m) => m.id === current)) back();
    render();
    // The demo shows its first message beside the list. A narrow screen, which shows one or the other, starts on the list.
    if (demoMessages && !current && messages.length && matchMedia('(min-width: 900px)').matches) await open(messages[0].id, false);
  } catch (error) { if (version === loadVersion) report(error); }
}

async function loadOlder(button) {
  // Keyboard users carry on at the first message that was added, if focus was on the button and has not moved since.
  const fromButton = document.activeElement === button;
  button.disabled = true;
  // Lock, sign-in and every refresh start a new version: a page that arrives after one of them is dropped.
  const version = loadVersion;
  try {
    const next = await api('messages?limit=100&before=' + encodeURIComponent(older));
    if (version !== loadVersion) return;
    const known = new Set(messages.map((m) => m.id));
    const added = next.messages.filter((m) => !known.has(m.id));
    messages = messages.concat(added);
    older = next.next || null;
    // Disabling the button may have taken focus off it, to the page.
    const stayed = fromButton && [button, document.body].includes(document.activeElement);
    render();
    if (stayed && added.length) rowFor(rowKey(added[0].id))?.focus();
  } catch (error) { if (version === loadVersion) { button.disabled = false; report(error); } }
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
