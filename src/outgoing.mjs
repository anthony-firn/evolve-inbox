// Optional sending, off unless MAIL_SEND_FROM is set. Bring your own key: each send carries the sender's own provider key,
// which is used for that one request and never stored, logged or returned. Design and limits: docs/setup.md#send-mail-optional.
import { createHash, randomUUID } from 'node:crypto';
import { InvalidMail, readBody } from './incoming.mjs';
import { line, updateIndex, wellFormed, writeJSON } from './mail-store.mjs';
import { json, noStore, ownOrigin, readerOrigins } from './security.mjs';

export const MAX_RECIPIENTS = 10;
const MAX_SEND_BYTES = 256_000, MAX_SUBJECT = 300, MAX_TEXT = 100_000, MAX_REFERENCES = 20;
const SENT_INDEX = 'sent/index', SENT_LIST = 1000, DAY_MS = 86_400_000, COPY_WINDOW_MS = 3_600_000;
const PROVIDER_DEADLINE_MS = 8_000;
// A pending record has no saved result. A minute after its last attempt, a repeat with the same key asks the provider again,
// which answers a known idempotency key with its first result for 24 hours.
const RETRY_AFTER_MS = 60_000, REPLAY_MS = 23 * 3_600_000;

const ATOM = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+";
const ADDRESS = new RegExp(`^${ATOM}(?:\\.${ATOM})*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$`);
/** Plain ASCII addresses only: no quoted local parts, comments or international addresses. */
export const isAddress = (value) => typeof value === 'string' && value.length <= 254 && value.indexOf('@') <= 64 && ADDRESS.test(value);
// ASCII case folding only: Unicode lowercasing turns some other characters into ASCII letters (the Kelvin sign into k).
const lower = (value) => value.replace(/[A-Z]+/g, (c) => c.toLowerCase());

/** Splits an address list at commas or semicolons outside quotes and angle brackets, and keeps what is inside <...>.
 * Tokens are not validated. The reader page runs this same function to prefill replies. */
export function addressesIn(value) {
  const found = [];
  let part = '', quoted = false, angle = false;
  const flush = () => {
    const inside = /<([^<>]*)>/.exec(part);
    const token = (inside ? inside[1] : part).trim();
    if (token) found.push(token);
    part = '';
  };
  for (const c of String(value || '')) {
    if ((c === ',' || c === ';') && !quoted && !angle) { flush(); continue; }
    if (c === '"' && !angle) quoted = !quoted;
    else if (c === '<' && !quoted) angle = true;
    else if (c === '>' && !quoted) angle = false;
    part += c;
  }
  flush();
  return found;
}

/** A reply goes to the parsed Reply-To addresses, else the parsed From: never to text from a display name. Messages
 * stored before addresses were parsed get an empty To. The reader page runs this same function. */
export function replyAddresses(message) {
  const parsed = (message && message.addresses) || {};
  return ((parsed.replyTo && parsed.replyTo.length ? parsed.replyTo : parsed.from) || []).join(', ');
}

/** The domain a DMARC pass vouches for: that of the one parsed From address, when the provider's DMARC domain (the
 * organizational domain of the From header) is that domain or a parent of it, at a dot. Else ''. Display names are never
 * read, and domains compare in ASCII case only. Whether DMARC passed, and in a signed delivery, is the caller's check. The
 * reader page runs this same function. */
export function alignedDomain(message) {
  const from = message && message.addresses && message.addresses.from;
  if (!Array.isArray(from) || from.length !== 1 || typeof from[0] !== 'string' || from[0].lastIndexOf('@') < 1) return '';
  const ascii = (value) => value.replace(/[A-Z]+/g, (c) => c.toLowerCase());
  const domain = ascii(from[0].slice(from[0].lastIndexOf('@') + 1));
  const dmarc = typeof message.dmarcDomain === 'string' ? ascii(message.dmarcDomain) : '';
  return dmarc.includes('.') && (domain === dmarc || domain.endsWith('.' + dmarc)) ? domain : '';
}

// Message-IDs as they may appear in headers: printable ASCII without spaces or brackets inside. Anything else from a
// stored message, such as a line break, is dropped rather than copied into our headers.
const MSG_ID = /<[!-;=?-~]{1,250}>/g;
const messageIds = (value) => [value].flat(2).filter((v) => typeof v === 'string').flatMap((v) => v.match(MSG_ID) ?? []);
const single = (value) => typeof value === 'string' && /^<[!-;=?-~]{1,250}>$/.test(value.trim()) ? value.trim() : '';

const HEADER_UNSAFE = /[\p{Cc}\u2028\u2029]/u;
const TEXT_UNSAFE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

/** Same subject, recipients and body, after the changes mail transport makes (line endings, folding, trailing spaces). */
export function matchKey(subject, recipients, text) {
  const people = [...new Set(recipients.map(lower))].sort();
  const body = String(text).normalize('NFC').replace(/\r\n?/g, '\n').split('\n').map((l) => l.trimEnd()).join('\n').trim();
  return createHash('sha256').update(JSON.stringify([String(subject).normalize('NFC').replace(/\s+/g, ' ').trim(), people, body])).digest('hex').slice(0, 32);
}

/** null when sending is off; { invalid: SETTING_NAME } when misconfigured. Setting values are never echoed. */
export function sendSettings(setting) {
  const value = setting('MAIL_SEND_FROM').trim();
  if (!value) return null;
  const named = /^([^<>",;\\\p{Cc}\u2028\u2029]{0,78}?)\s*<([^<>\s]+)>$/u.exec(value);
  const address = named ? named[2] : value;
  // Only the inbox's own address: with MAIL_DOMAIN set, the From domain must be it or one of its subdomains.
  const domain = lower(setting('MAIL_DOMAIN').trim());
  const own = lower(address.slice(address.lastIndexOf('@') + 1));
  if (!isAddress(address) || (domain && own !== domain && !own.endsWith('.' + domain))) return { invalid: 'MAIL_SEND_FROM' };
  const limit = setting('MAIL_SEND_DAILY_LIMIT').trim() || '20';
  if (!/^\d{1,3}$/.test(limit) || Number(limit) < 1 || Number(limit) > 500) return { invalid: 'MAIL_SEND_DAILY_LIMIT' };
  const copy = lower(setting('MAIL_SEND_COPY_SELF').trim()) || 'on';
  if (copy !== 'on' && copy !== 'off') return { invalid: 'MAIL_SEND_COPY_SELF' };
  const name = named?.[1].trim();
  return { from: name ? `${name} <${address}>` : address, address, dailyLimit: Number(limit), copySelf: copy === 'on' };
}

// Failures before a connection exists: the provider never saw the request, so the next provider cannot cause a duplicate.
const NOT_CONNECTED = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_CONNECT_TIMEOUT',
  'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID']);
const notConnected = (error) => NOT_CONNECTED.has(error?.cause?.code) || NOT_CONNECTED.has(error?.cause?.cause?.code);

/** In order. A provider is used only when the request carries its credential. Resend's API does not accept browser
 * requests, so the inbox relays the call; its Idempotency-Key makes a repeated request return the first result. */
export const PROVIDERS = [{
  name: 'resend',
  credential: /^re_[A-Za-z0-9_-]{8,250}$/,
  async send({ message, credential, idempotencyKey, fetch }) {
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(PROVIDER_DEADLINE_MS),
      headers: { Authorization: 'Bearer ' + credential, 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey },
      // Headers in a fixed order, so a repeat built from the stored record (PostgreSQL reorders JSON keys) is the same request.
      body: JSON.stringify({ from: message.from, to: message.to, ...(message.cc.length && { cc: message.cc }),
        ...(message.bcc.length && { bcc: message.bcc }), subject: message.subject, text: message.text,
        headers: Object.fromEntries(Object.entries(message.headers).sort(([a], [b]) => (a < b ? -1 : 1))) }),
    });
    let data = null;
    try { data = await response.json(); } catch { /* The status alone decides the outcome. */ }
    return { status: response.status, id: data?.id, name: data?.name, message: data?.message };
  },
}];

/** sent: accepted. A definite refusal (no connection, or a 4xx other than 408 and 409) moves on to the next provider;
 * failed means every provider refused. unknown (timeout, dropped connection, 5xx, 408, 409) stops at once and is never
 * retried automatically, because the provider may have accepted the message. */
export async function deliver(providers, credentials, message, idempotencyKey, fetch) {
  const attempts = [];
  for (const provider of providers) {
    const credential = credentials[provider.name];
    if (!credential) continue;
    const clean = (text) => line(String(text ?? ''), 200).split(credential).join('[key]').replace(/\bre_[A-Za-z0-9_-]{8,}/g, '[key]');
    let attempt;
    try {
      const r = await provider.send({ message, credential, idempotencyKey, fetch });
      const outcome = r.status >= 200 && r.status < 300 ? 'sent' : r.status >= 400 && r.status < 500 && r.status !== 408 && r.status !== 409 ? 'rejected' : 'unknown';
      const name = typeof r.name === 'string' && /^[a-z_]{1,64}$/.test(r.name) ? r.name : 'http_' + r.status;
      attempt = { provider: provider.name, outcome, http: r.status,
        ...(outcome === 'sent' ? { providerId: typeof r.id === 'string' ? clean(r.id) : '' } : { error: name + (r.message ? ': ' + clean(r.message) : '') }) };
    } catch (error) {
      const outcome = notConnected(error) ? 'rejected' : 'unknown';
      attempt = { provider: provider.name, outcome, error: outcome === 'rejected' ? 'not_connected' : error?.name === 'TimeoutError' ? 'timeout' : 'network' };
    }
    attempts.push(attempt);
    if (attempt.outcome !== 'rejected') break;
  }
  const last = attempts.at(-1) ?? { outcome: 'rejected', provider: '', error: 'no_provider' };
  return { status: last.outcome === 'rejected' ? 'failed' : last.outcome, provider: last.provider, providerId: last.providerId ?? '', error: last.error ?? '', attempts };
}

// Browsers mark cross-site requests with Sec-Fetch-Site and send Origin with every POST. A request with neither is not from a
// web page, so it must carry the password itself: a session cookie alone never sends mail. With MAIL_SITE_URL set, only
// that origin counts; without it, the request's own origin or Host header (which a proxy may rewrite). A reader page on an
// origin the owner listed in MAIL_READER_ORIGINS may send too, with the password in the request.
function sameOrigin(req, setting) {
  const origin = req.headers.get('origin');
  if (origin && (readerOrigins(setting('MAIL_READER_ORIGINS')) ?? []).includes(origin)) return req.headers.has('authorization');
  const site = req.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') return false;
  if (!origin) return !site && req.headers.has('authorization');
  return ownOrigin(req, origin, setting);
}

// The provider has answered but the record could not be updated. The reserved record stays pending until a repeat with the
// same send key and Resend key asks the provider again and saves its answer. Only the provider's idempotency key, which
// Resend keeps for 24 hours, stops that repeat from sending a second time; the inbox never repeats a recorded result.
const AGAIN = 'Send it again in a minute with the same Resend key. The repeat uses the same Resend idempotency key, which Resend keeps for 24 hours to stop a second send.';
const UNSAVED = {
  sent: 'The message was sent, but its record could not be saved. ' + AGAIN,
  unknown: 'The provider did not confirm the message, and its record could not be saved. It may have been sent. ' + AGAIN,
  failed: 'The provider refused the message, so nothing was sent, and its record could not be saved. ' + AGAIN,
};
const OUTCOMES = {
  sent: [200, ''],
  pending: [202, 'This message is still being sent, or its result was not saved. ' + AGAIN],
  unknown: [202, 'The provider did not confirm this message. It may have been sent: check Sent before sending it again.'],
  failed: [502, 'The provider refused this message, so nothing was sent.'],
};
// What a reader sees. Once the provider no longer keeps the idempotency key, a pending record can never be checked and
// is not confirmed. The key check stays in storage.
function shown({ keyCheck, ...entry }, at) {
  return entry.status === 'pending' && at - entry.createdAt >= REPLAY_MS ? { ...entry, status: 'unknown', error: entry.error || 'not_saved' } : entry;
}
const retryable = (entry, at) => entry.status === 'pending' && !!entry.keyCheck && at - entry.createdAt < REPLAY_MS &&
  at - Math.max(entry.createdAt, entry.retriedAt ?? 0) >= RETRY_AFTER_MS;
// A one-way check of the provider keys, bound to one record, so a repeat can prove it carries the same keys. The keys are
// long and random, so the check reveals nothing useful about them; the keys themselves are never stored.
const keyCheckOf = (id, pairs) => createHash('sha256').update(JSON.stringify(['evolve-inbox/send-key-check/1', id, pairs])).digest('hex');

// duplicate: this request returned an existing record and called no provider.
function outcome(stored, duplicate = false) {
  const { keyCheck, ...entry } = stored;
  const [status, text] = OUTCOMES[entry.status] ?? OUTCOMES.unknown;
  const body = { record: entry, duplicate };
  if (entry.status === 'failed') body.error = entry.error === 'storage' ? 'The message could not be stored, so nothing was sent.' : text + (entry.error ? ' (' + entry.error + ')' : '');
  else if (text) body.notice = text;
  return json(body, status);
}

/** Sent records: sent/<id> holds what was sent and never changes; sent/index holds every record's status, updated by
 * compare-and-swap, and is the source of the daily limit. Both live in the same store as the mail. */
export function createSender({ store, setting, now, fetch, providers = PROVIDERS }) {
  async function find(s, id) {
    const [content, list] = await Promise.all([s.get('sent/' + id, { type: 'json' }), s.get(SENT_INDEX, { type: 'json' })]);
    const entry = (list ?? []).find((e) => e.id === id);
    return content || entry ? shown({ ...entry, ...content }, now()) : null;
  }

  async function parentOf(s, id) {
    if (id == null || id === '') return null;
    if (typeof id !== 'string' || !/^[a-z0-9-]{10,40}$/.test(id)) throw new InvalidMail('inReplyTo must be the ID of a stored message.');
    let subject, inReplyTo, references;
    if (id.startsWith('sent-')) {
      // A follow-up to our own message: recipients saw the delivered Message-ID, which can differ from the one we generated.
      const sent = await find(s, id);
      if (!sent) throw new InvalidMail('The sent message to follow up was not found.', 404);
      const own = [single(sent.messageId), single(sent.deliveredMessageId)].filter(Boolean);
      ({ subject } = sent);
      inReplyTo = own.at(-1);
      references = [...messageIds(sent.headers?.References), ...own];
    } else {
      const m = await s.get('msg/' + id, { type: 'json' });
      if (!m) throw new InvalidMail('The message to reply to was not found.', 404);
      ({ subject } = m);
      inReplyTo = single(m.messageId);
      references = [...messageIds(m.references), inReplyTo].filter(Boolean);
    }
    // Keep the first ID (the start of the thread) and the most recent ones.
    const refs = [...new Set(references)];
    const kept = refs.length > MAX_REFERENCES ? [refs[0], ...refs.slice(1 - MAX_REFERENCES)] : refs;
    return { id, subject: line(String(subject ?? ''), 200),
      headers: { ...(inReplyTo && { 'In-Reply-To': inReplyTo }), ...(kept.length && { References: kept.join(' ') }) } };
  }

  function recipients(value, field) {
    const list = value == null ? [] : Array.isArray(value) ? value : [value];
    if (!list.every((v) => typeof v === 'string')) throw new InvalidMail(field + ' must be text.');
    const found = list.flatMap(addressesIn);
    // Name the position, not the value: whatever was typed is never echoed back.
    found.forEach((address, i) => { if (!isAddress(address)) throw new InvalidMail(`${field} address ${i + 1} is not a valid email address. Separate addresses with commas.`); });
    return found;
  }

  /** The exact message the review screen shows and the provider receives. */
  async function draft(s, body, config) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new InvalidMail('Send a JSON object.');
    const seen = new Set();
    const unique = (list) => list.filter((address) => {
      const key = lower(address);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    const to = unique(recipients(body.to, 'To')), cc = unique(recipients(body.cc, 'Cc'));
    if (!to.length) throw new InvalidMail('Add at least one To address.');
    if (to.length + cc.length > MAX_RECIPIENTS) throw new InvalidMail(`Send to at most ${MAX_RECIPIENTS} addresses, To and Cc together.`);
    const subject = typeof body.subject === 'string' ? body.subject.trim() : '';
    if (!subject) throw new InvalidMail('Add a subject.');
    if (subject.length > MAX_SUBJECT || HEADER_UNSAFE.test(subject) || subject !== wellFormed(subject)) throw new InvalidMail(`The subject must be one line of at most ${MAX_SUBJECT} characters.`);
    const text = typeof body.text === 'string' ? body.text : '';
    if (!text.trim()) throw new InvalidMail('Write a message.');
    if (text.length > MAX_TEXT || TEXT_UNSAFE.test(text) || text !== wellFormed(text)) throw new InvalidMail(`The message must be plain text of at most ${MAX_TEXT} characters, without control characters.`);
    const parent = await parentOf(s, body.inReplyTo);
    // A copy to our own address comes back through the webhook with the Message-ID recipients see (claimCopy).
    const bcc = config.copySelf && !seen.has(lower(config.address)) ? [config.address] : [];
    return { from: config.from, to, cc, bcc, subject, text, inReplyTo: parent?.id ?? null, replyingTo: parent ? parent.subject || '(no subject)' : '', headers: parent?.headers ?? {} };
  }

  async function finish(s, id, change, ifPending = false) {
    let saved = null;
    await updateIndex(s, (list) => {
      const i = list.findIndex((e) => e.id === id);
      saved = list[i] ?? null;
      // A repeat only fills in a result that was never saved.
      if (i < 0 || (ifPending && list[i].status !== 'pending')) return list;
      const next = [...list];
      // A signed copy that came back first has already proved delivery. An unsigned one proves nothing (claimCopy).
      saved = next[i] = { ...list[i], ...change, ...(list[i].deliveredMessageId && list[i].confirmedBy !== 'unsigned-copy' && { status: 'sent' }) };
      return next;
    }, SENT_INDEX);
    return saved;
  }

  async function send(req, principal, record) {
    const config = sendSettings(setting);
    if (!config || config.invalid) throw new InvalidMail(config ? `Sending is off until ${config.invalid} is valid.` : 'Sending is not configured. Set MAIL_SEND_FROM to turn it on.', 501);
    if (!sameOrigin(req, setting)) {
      record('access_denied', 'reader', { actor: principal.actor, reason: 'origin' });
      throw new InvalidMail('Send from the inbox page.', 403);
    }
    if (!/^application\/json(?:\s*;|$)/i.test(req.headers.get('content-type') || '')) throw new InvalidMail('Use application/json.', 415);
    let body;
    try { body = JSON.parse((await readBody(req, MAX_SEND_BYTES, 'The message is too large to send.'))?.toString('utf8')); }
    catch (error) { if (error instanceof InvalidMail) throw error; throw new InvalidMail('Send a JSON object.'); }
    const s = store();
    const message = await draft(s, body, config);
    if (body.review === true) return json({ message });

    // Bring your own key: only this request uses it. It is kept out of every record, response and log.
    const credentials = body.credentials && typeof body.credentials === 'object' ? body.credentials : {};
    const usable = providers.filter((p) => typeof credentials[p.name] === 'string' && credentials[p.name]);
    if (!usable.length) throw new InvalidMail('Paste your Resend API key to send. It starts with re_.');
    if (usable.some((p) => !p.credential.test(credentials[p.name]))) throw new InvalidMail('That is not a Resend API key. It starts with re_.');

    // The client sends the same key when it repeats a send, so a repeat returns the first record instead of sending twice.
    const key = body.key ?? randomUUID();
    if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(key)) throw new InvalidMail('key must be 16 to 128 letters, digits, - or _.');
    const id = 'sent-' + createHash('sha256').update(key).digest('hex').slice(0, 24);
    const keyCheck = keyCheckOf(id, usable.map((p) => [p.name, credentials[p.name]]));
    const at = now();
    const match = matchKey(message.subject, [...message.to, ...message.cc], message.text);
    const messageId = `<${randomUUID()}@${config.address.slice(config.address.lastIndexOf('@') + 1)}>`;
    const headers = { 'Message-ID': messageId, ...message.headers };
    const entry = { id, createdAt: at, status: 'pending', to: message.to, cc: message.cc, subject: line(message.subject, 200), messageId, inReplyTo: message.inReplyTo, match, keyCheck };
    let existing = null, retry = false, otherKey = false, wait = 0;
    // Reserve the record before calling the provider; the same compare-and-swap counts the limit, so racing sends cannot pass it.
    await updateIndex(s, (list) => {
      const i = list.findIndex((e) => e.id === id);
      existing = list[i] ?? null;
      retry = otherKey = false;
      wait = 0;
      if (existing) {
        // The provider's answer to this key was never saved: one repeat at a time asks again with the same idempotency key.
        // Another provider key could belong to another account, which does not know that idempotency key.
        if (existing.match !== match || existing.inReplyTo !== message.inReplyTo || !retryable(existing, at)) return list;
        if (existing.keyCheck !== keyCheck) { otherKey = true; return list; }
        retry = true;
        const next = [...list];
        next[i] = { ...existing, retriedAt: at };
        return next;
      }
      const recent = list.filter((e) => e.createdAt > at - DAY_MS);
      if (recent.length >= config.dailyLimit) { wait = Math.min(...recent.map((e) => e.createdAt)) + DAY_MS - at; return list; }
      return [entry, ...list].slice(0, SENT_LIST);
    }, SENT_INDEX);
    if (existing && !retry) {
      if (existing.match !== match || existing.inReplyTo !== message.inReplyTo) throw new InvalidMail('This send key was already used for a different message.', 409);
      if (otherKey) throw new InvalidMail('Use the same Resend key as the first attempt. A different key could send this message twice.', 409);
      return outcome(shown(existing, at), true);
    }
    if (wait) {
      record('send_limited', 'reader', { actor: principal.actor });
      return Response.json({ error: `The sending limit of ${config.dailyLimit} messages in 24 hours is reached. Try again later.` },
        { status: 429, headers: { ...noStore, 'Retry-After': String(Math.max(1, Math.ceil(wait / 1000))) } });
    }
    let sent;
    if (retry) {
      // The repeat sends exactly what was stored, so the provider recognises it.
      const stored = await s.get('sent/' + id, { type: 'json' });
      // The message is stored before any provider call, so a record without it was never sent.
      if (!stored) return outcome((await finish(s, id, { status: 'failed', error: 'storage', updatedAt: now() }, true)) ?? existing, true);
      sent = { from: stored.from, to: stored.to, cc: stored.cc, bcc: stored.bcc, subject: stored.subject, text: stored.text, headers: stored.headers };
    } else {
      sent = { from: message.from, to: message.to, cc: message.cc, bcc: message.bcc, subject: message.subject, text: message.text, headers };
      try {
        await writeJSON(s, 'sent/' + id, { id, createdAt: at, ...sent, messageId, inReplyTo: message.inReplyTo }, { onlyIfNew: true });
      } catch (error) {
        await finish(s, id, { status: 'failed', error: 'storage' }).catch(() => { /* Stays pending; a repeat with the same key resolves it. */ });
        throw error;
      }
    }
    const result = await deliver(usable, credentials, sent, id, fetch);
    record({ sent: 'mail_sent', failed: 'send_failed', unknown: 'send_unknown' }[result.status], 'reader', { actor: principal.actor });
    let saved;
    try { saved = await finish(s, id, { ...result, updatedAt: now() }, retry); }
    catch {
      record('storage_unavailable', 'reader');
      return json({ error: UNSAVED[result.status], record: { id, status: 'pending' } }, 503, { 'Retry-After': String(RETRY_AFTER_MS / 1000) });
    }
    // A repeat that reached the provider is a new answer, not a copy of a saved one.
    return outcome(saved ?? { ...(existing ?? entry), ...result });
  }

  /** A copy leaves the inbox only if the provider parsed exactly one From address, equal to ours (display names are never
   * read), DMARC passed for our own domain, and it matches an unclaimed record sent within the hour: same subject, parsed To
   * and Cc, and text. Every parsed address must be a plain ASCII address, as every send is. Anything else, including mail
   * stored without parsed addresses, is ordinary inbox mail. */
  async function claimCopy(s, item) {
    const config = sendSettings(setting);
    const from = item.addresses?.from;
    // With MAIL_HOOK_SIGNING_KEY set, only a signed delivery can claim a send. Without it no delivery is signed: a copy still
    // records the delivered Message-ID, but anyone holding the hook URL could have posted it, so it leaves the provider's
    // status alone and the record says so (confirmedBy). The reader shows "unsigned copy received" (docs/security.md).
    const signed = item.auth?.signed === true;
    if (setting('MAIL_HOOK_SIGNING_KEY').trim() && !signed) return false;
    if (!config || config.invalid || item.auth?.dmarc !== 'pass' || !Array.isArray(from) || from.length !== 1 ||
        ![...from, ...(item.addresses.to ?? []), ...(item.addresses.cc ?? [])].every(isAddress) ||
        lower(from[0]) !== lower(config.address)) return false;
    // mailauth reports the organizational domain of the From header, so ours or a parent of ours, at a dot.
    if (!alignedDomain(item)) return false;
    const delivered = single(item.messageId);
    if (!delivered) return false;
    const match = matchKey(item.subject, [...(item.addresses.to ?? []), ...(item.addresses.cc ?? [])], item.text);
    const at = now();
    let claimed = false;
    await updateIndex(s, (list) => {
      // A provider retry of a copy that is already claimed.
      claimed = list.some((e) => e.match === match && e.deliveredMessageId === delivered);
      if (claimed) return list;
      // The list is newest first; the oldest unclaimed match takes the copy.
      const i = list.findLastIndex((e) => e.match === match && !e.deliveredMessageId && e.status !== 'failed' &&
        at - e.createdAt >= -60_000 && at - e.createdAt <= COPY_WINDOW_MS);
      if (i < 0) return list;
      claimed = true;
      const next = [...list];
      next[i] = { ...list[i], ...(signed && { status: 'sent' }), confirmedBy: signed ? 'signed-copy' : 'unsigned-copy',
        deliveredMessageId: delivered, deliveredAt: at, auth: item.auth };
      return next;
    }, SENT_INDEX);
    return claimed;
  }

  async function list(s) {
    const config = sendSettings(setting);
    const at = now();
    const items = ((await s.get(SENT_INDEX, { type: 'json' })) ?? []).map((e) => shown(e, at));
    const enabled = !!config && !config.invalid;
    return { enabled, ...(enabled ? { from: config.from, dailyLimit: config.dailyLimit, copySelf: config.copySelf, maxRecipients: MAX_RECIPIENTS } : config ? { invalid: config.invalid } : {}),
      sentLast24h: items.filter((e) => e.createdAt > at - DAY_MS).length, items };
  }

  return { send, claimCopy, list, get: find };
}
