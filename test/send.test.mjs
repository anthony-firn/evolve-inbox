import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test } from 'node:test';
import { createInbox } from '../src/inbox.mjs';
import { oidcSettings, SESSION_COOKIE } from '../src/oidc.mjs';
import { readIncoming } from '../src/incoming.mjs';
import { addressesIn, alignedDomain, createSender, deliver, replyAddresses, sendSettings } from '../src/outgoing.mjs';
import { createPostgresStore } from '../src/postgres-store.mjs';
import { memoryStore } from './memory-store.mjs';

// Fictional addresses and a fictional key. fetch is always mocked: these tests never reach a mail provider.
const KEY = 're_fictional_test_key_0123456789';
const SITE = 'https://example.com';
const DAY = 86_400_000;
const BASE = { MAIL_PASSWORD: 'test-password', MAIL_HOOK_SECRET: 'test-hook-secret', MAIL_SEND_FROM: 'Morgan <hello@example.com>' };
// Forward Email reports mailauth's DMARC result, whose header.from is the organizational domain of the From header.
const dmarcPass = (domain = 'example.com') => ({ status: { result: 'pass', header: { from: domain } } });
const one = (address, name) => ({ value: [{ address, ...(name ? { name } : {}) }] });

function setup(overrides = {}, reply = (n) => Response.json({ id: 'provider-' + n })) {
  const store = memoryStore();
  const settings = { ...BASE, ...overrides };
  const calls = [], events = [], responses = [];
  let clock = Date.parse('2026-12-01T12:00:00Z');
  const fetch = async (url, init) => { calls.push({ url, init, body: JSON.parse(init.body) }); return reply(calls.length); };
  const handle = createInbox({ store: () => store, setting: (k) => settings[k] ?? '', fetch, now: () => clock, audit: (e) => events.push(e) });
  // A browser on the inbox page by default. A null header value leaves that header out.
  const call = async (path, { method = 'GET', body, headers = {} } = {}) => {
    const all = { Authorization: 'Bearer test-password', 'Content-Type': 'application/json', Origin: SITE, 'Sec-Fetch-Site': 'same-origin', ...headers };
    const response = await handle(new Request(SITE + '/mail' + path, { method,
      headers: Object.fromEntries(Object.entries(all).filter(([, v]) => v !== null)),
      ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }) }), { ip: '192.0.2.40' });
    const text = await response.text();
    responses.push(text);
    return { status: response.status, headers: response.headers, data: /^[[{]/.test(text) ? JSON.parse(text) : text };
  };
  const send = (fields = {}, init = {}) => call('/api/send', { method: 'POST', ...init,
    body: { to: 'alex@example.org', subject: 'Hello', text: 'Hi Alex,\n\nA fictional test message.\n', credentials: { resend: KEY }, ...fields } });
  const receive = (message) => call('/hook/test-hook-secret', { method: 'POST', body: message });
  const sentKeys = () => [...store.data.keys()].filter((k) => k.startsWith('sent/'));
  const inbox = async () => (await call('/api/messages')).data;
  const sent = async () => (await call('/api/sent')).data;
  return { store, settings, calls, events, responses, call, send, receive, sentKeys, inbox, sent, tick: (ms) => { clock += ms; } };
}

// The key must never come back or be kept: not in storage, responses or audit events.
function assertKeyKept(t, key = KEY) {
  for (const text of [JSON.stringify([...t.store.data]), ...t.responses, JSON.stringify(t.events)]) assert.ok(!text.includes(key), 'the sender key is never stored or returned');
}

test('sending is off unless MAIL_SEND_FROM is set; settings are checked and never echoed', async () => {
  const off = setup({ MAIL_SEND_FROM: '' });
  const refused = await off.send();
  assert.equal(refused.status, 501);
  assert.match(refused.data.error, /Sending is not configured/);
  assert.deepEqual(await off.sent(), { enabled: false, sentLast24h: 0, items: [] });
  assert.equal(off.calls.length, 0);
  assert.deepEqual(off.sentKeys(), []);
  for (const [settings, name] of [[{ MAIL_SEND_FROM: 'not an address' }, 'MAIL_SEND_FROM'], [{ MAIL_SEND_FROM: 'Name <a@example.org>\r\nBcc: x@example.org' }, 'MAIL_SEND_FROM'],
    [{ MAIL_SEND_FROM: 'hello@example.net', MAIL_DOMAIN: 'example.com' }, 'MAIL_SEND_FROM'], [{ MAIL_SEND_DAILY_LIMIT: '0' }, 'MAIL_SEND_DAILY_LIMIT'],
    [{ MAIL_SEND_DAILY_LIMIT: '501' }, 'MAIL_SEND_DAILY_LIMIT'], [{ MAIL_SEND_DAILY_LIMIT: 'lots' }, 'MAIL_SEND_DAILY_LIMIT'], [{ MAIL_SEND_COPY_SELF: 'yes' }, 'MAIL_SEND_COPY_SELF']]) {
    const t = setup(settings);
    const response = await t.send();
    assert.equal(response.status, 501);
    assert.equal(response.data.error, `Sending is off until ${name} is valid.`);
    assert.equal((await t.sent()).enabled, false);
    assert.equal(t.calls.length, 0);
  }
  const settings = (values) => sendSettings((name) => values[name] ?? '');
  assert.deepEqual(settings({ MAIL_SEND_FROM: ' Morgan Example <hello@mail.example.com> ', MAIL_DOMAIN: 'example.com' }),
    { from: 'Morgan Example <hello@mail.example.com>', address: 'hello@mail.example.com', dailyLimit: 20, copySelf: true });
  assert.deepEqual(settings({ MAIL_SEND_FROM: 'hello@example.com', MAIL_SEND_DAILY_LIMIT: '5', MAIL_SEND_COPY_SELF: 'OFF' }),
    { from: 'hello@example.com', address: 'hello@example.com', dailyLimit: 5, copySelf: false });
});

test('review shows exactly what would be sent, parses address lists and calls no provider', async () => {
  const t = setup();
  const response = await t.send({ review: true, credentials: undefined, to: 'Alex <alex@example.org>, "Doe, Sam" <sam@example.org>', cc: ['ALEX@example.org; riley@example.org'], subject: '  Hello  ' });
  assert.equal(response.status, 200);
  assert.deepEqual(response.data.message, { from: 'Morgan <hello@example.com>', to: ['alex@example.org', 'sam@example.org'], cc: ['riley@example.org'],
    bcc: ['hello@example.com'], subject: 'Hello', text: 'Hi Alex,\n\nA fictional test message.\n', inReplyTo: null, replyingTo: '', headers: {} });
  assert.equal(t.calls.length, 0);
  assert.deepEqual(t.sentKeys(), []);
  // Sending to its own address already brings a copy back; no Bcc is added.
  assert.deepEqual((await t.send({ review: true, cc: 'Hello@Example.com' })).data.message.bcc, []);
  assert.deepEqual((await setup({ MAIL_SEND_COPY_SELF: 'off' }).send({ review: true })).data.message.bcc, []);
  assert.deepEqual(addressesIn('Doe, Jane <jane@example.org>; "a, b" <c@example.org>,,d@example.org'), ['Doe', 'jane@example.org', 'c@example.org', 'd@example.org']);
});

test('header injection, bad addresses, control characters and oversized input are refused before any provider call', async () => {
  const t = setup();
  const many = (n, domain) => Array.from({ length: n }, (_, i) => `person${i}@${domain}`);
  for (const fields of [
    { to: 'alex@example.org\r\nBcc: victim@example.net' }, { to: 'alex@example.org\nBcc: victim@example.net' }, { to: 'not-an-address' },
    { to: 'alex@example.org victim@example.net' }, { to: '"quoted local"@example.org' }, { to: '' }, { to: [] }, { to: ['alex@example.org', 42] },
    { cc: 'Name <broken@example.org' }, { to: many(6, 'example.org'), cc: many(5, 'example.net') },
    { subject: 'Hi\r\nBcc: victim@example.net' }, { subject: 'Hi\nthere' }, { subject: 'Tab\there' }, { subject: 'Line\u2028break' }, { subject: '   ' },
    { subject: 'x'.repeat(301) }, { subject: 'Half \ud800' }, { subject: 7 },
    { text: 'Hi\u0000' }, { text: '\u001b[31mred' }, { text: '\n \n' }, { text: 'x'.repeat(100_001) }, { text: 'Half \udc00' },
    { inReplyTo: '../index' }, { inReplyTo: 'mail-0000000000000000' }, { inReplyTo: 'sent-000000000000000000000000' },
    { credentials: undefined }, { credentials: {} }, { credentials: { resend: 'sk_live_not_resend' } }, { credentials: { resend: 're_short' } },
    { credentials: { resend: 're_fictional\r\nX-Injected: 1' } }, { key: 'short' }, { key: 'has spaces in the key value' },
    'not an object', [1, 2],
  ]) {
    const response = typeof fields === 'string' || Array.isArray(fields) ? await t.call('/api/send', { method: 'POST', body: fields }) : await t.send(fields);
    assert.ok([400, 404].includes(response.status), JSON.stringify(fields).slice(0, 80) + ' -> ' + response.status);
    assert.equal(typeof response.data.error, 'string');
  }
  // What was typed is never echoed back.
  assert.ok(!t.responses.some((text) => text.includes('victim@example.net') || text.includes('sk_live')));
  assert.equal((await t.call('/api/send', { method: 'POST', body: '{', headers: {} })).status, 400);
  assert.equal((await t.call('/api/send', { method: 'POST', body: '{}', headers: { 'Content-Type': 'text/plain' } })).status, 415);
  assert.equal((await t.send({ text: 'x'.repeat(300_000) })).status, 413);
  assert.equal(t.calls.length, 0);
  assert.deepEqual(t.sentKeys(), []);
});

test('only the inbox page, or a script holding the password, can send; readers cannot', async () => {
  const t = setup();
  for (const headers of [{ 'Sec-Fetch-Site': 'cross-site' }, { 'Sec-Fetch-Site': 'same-site' }, { 'Sec-Fetch-Site': null, Origin: 'https://elsewhere.example' },
    { Origin: 'null' }, { Origin: null }, { 'Sec-Fetch-Site': null, Origin: 'http://example.com.elsewhere.example' }]) {
    const response = await t.send({}, { headers });
    assert.equal(response.status, 403, JSON.stringify(headers));
    assert.deepEqual([t.events.at(-1).event, t.events.at(-1).reason], ['access_denied', 'origin']);
  }
  assert.equal(t.calls.length, 0);
  // A script with the password sends no browser headers at all.
  assert.equal((await t.send({}, { headers: { Origin: null, 'Sec-Fetch-Site': null } })).status, 200);
  assert.equal((await t.send({}, { headers: { Authorization: 'Bearer wrong' } })).status, 401);
  assert.equal(t.calls.length, 1);
  // With MAIL_SITE_URL set, only that origin counts, even when the request or Host says otherwise (a proxy may rewrite Host).
  const proxied = setup({ MAIL_SITE_URL: 'https://inbox.example.org' });
  assert.equal((await proxied.send({}, { headers: { Origin: SITE } })).status, 403);
  assert.equal((await proxied.send({}, { headers: { Origin: 'https://evil.example', Host: 'evil.example' } })).status, 403);
  assert.equal((await proxied.send({}, { headers: { Origin: 'https://inbox.example.org' } })).status, 200);

  // Identity provider sessions: a reader can list Sent but not send; an admin can send from the inbox page only.
  const oidc = { MAIL_OIDC_ENABLED: 'true', MAIL_SITE_URL: SITE, MAIL_OIDC_ISSUER: 'https://idp.example.org', MAIL_OIDC_CLIENT_ID: 'inbox',
    MAIL_OIDC_ROLES: JSON.stringify({ admin: ['inbox-admins'], reader: ['inbox-readers'] }) };
  const s = setup(oidc);
  const fingerprint = oidcSettings((name) => s.settings[name] ?? '').fingerprint;
  const session = async (role, letter) => {
    const id = letter.repeat(43);
    await s.store.setJSON('security/session/' + createHash('sha256').update(id).digest('hex'),
      { actor: '0123456789abcdef', role, name: 'Fictional ' + role, config: fingerprint, created: Date.parse('2026-12-01T11:00:00Z'), expires: Date.parse('2026-12-01T13:00:00Z') });
    return { Authorization: null, Cookie: `${SESSION_COOKIE}=${id}` };
  };
  const reader = await session('reader', 'r'), admin = await session('admin', 'a');
  assert.equal((await s.call('/api/sent', { headers: reader })).status, 200);
  assert.equal((await s.send({}, { headers: reader })).status, 403);
  assert.equal((await s.send({}, { headers: { ...admin, Origin: null } })).status, 403);
  assert.equal((await s.send({}, { headers: admin })).status, 200);
  assert.equal(s.calls.length, 1);
});

test('a send relays the sender key to Resend once, records the attempt and keeps the key out of every record', async () => {
  const t = setup();
  const response = await t.send({ cc: 'Riley <riley@example.org>' });
  assert.equal(response.status, 200);
  const { record } = response.data;
  assert.equal(record.status, 'sent');
  assert.equal(record.provider, 'resend');
  assert.equal(record.providerId, 'provider-1');
  assert.match(record.messageId, /^<[0-9a-f-]{36}@example\.com>$/);
  assert.equal(t.calls.length, 1);
  const [{ url, init, body }] = t.calls;
  assert.equal(url, 'https://api.resend.com/emails');
  assert.equal(init.method, 'POST');
  assert.equal(init.redirect, 'error');
  assert.deepEqual(init.headers, { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json', 'Idempotency-Key': record.id });
  assert.deepEqual(body, { from: 'Morgan <hello@example.com>', to: ['alex@example.org'], cc: ['riley@example.org'], bcc: ['hello@example.com'],
    subject: 'Hello', text: 'Hi Alex,\n\nA fictional test message.\n', headers: { 'Message-ID': record.messageId } });
  const list = await t.sent();
  assert.equal(list.enabled, true);
  assert.equal(list.from, 'Morgan <hello@example.com>');
  assert.equal(list.sentLast24h, 1);
  assert.equal(list.items[0].id, record.id);
  const full = (await t.call('/api/sent/' + record.id)).data;
  assert.equal(full.text, body.text);
  assert.deepEqual(full.bcc, ['hello@example.com']);
  assert.deepEqual(full.headers, { 'Message-ID': record.messageId });
  assert.equal((await t.call('/api/sent/sent-000000000000000000000000')).status, 404);
  assert.deepEqual(t.events.map((e) => e.event), ['mail_sent']);
  assert.deepEqual(Object.keys(t.events[0]).sort(), ['at', 'event', 'schema', 'surface']);
  assert.deepEqual(await t.inbox(), [], 'sent mail stays out of the inbox list');
  assertKeyKept(t);
});

test('repeating a send with the same key returns the first record; a changed message under that key is refused', async () => {
  const t = setup();
  const key = 'retry-key-0123456789';
  const first = await t.send({ key });
  const again = await t.send({ key });
  assert.equal(again.status, 200);
  assert.equal(again.data.duplicate, true);
  assert.equal(again.data.record.id, first.data.record.id);
  assert.equal((await t.send({ key, text: 'Something else' })).status, 409);
  const parallel = await Promise.all(Array.from({ length: 5 }, () => t.send({ key: 'parallel-key-0123456789' })));
  assert.equal(new Set(parallel.map((r) => r.data.record.id)).size, 1);
  assert.equal(t.calls.length, 2, 'one provider call per key');
  assert.equal((await t.sent()).items.length, 2);
});

test('the daily limit counts every recorded attempt, holds under concurrency and frees up after 24 hours', async () => {
  const t = setup({ MAIL_SEND_DAILY_LIMIT: '2' }, (n) => n === 1 ? Response.json({ name: 'validation_error', message: 'Invalid' }, { status: 422 }) : Response.json({ id: 'p' + n }));
  assert.equal((await t.send()).status, 502);
  assert.equal((await t.send()).status, 200);
  const limited = await t.send();
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('Retry-After'), String(DAY / 1000));
  assert.match(limited.data.error, /2 messages in 24 hours/);
  assert.equal(t.events.at(-1).event, 'send_limited');
  assert.equal(t.calls.length, 2);
  t.tick(DAY);
  assert.equal((await t.send()).status, 200);

  const busy = setup({ MAIL_SEND_DAILY_LIMIT: '3' });
  const results = await Promise.all(Array.from({ length: 8 }, () => busy.send()));
  assert.equal(results.filter((r) => r.status === 200).length, 3);
  assert.equal(results.filter((r) => r.status === 429).length, 5);
  assert.equal(busy.calls.length, 3);
});

test('provider outcomes: refusals fail, ambiguous results are unknown and never retried, errors never carry the key', async () => {
  const reset = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('socket'), { code: 'ECONNRESET' }) });
  const refused = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect'), { code: 'ECONNREFUSED' }) });
  const timeout = new DOMException('The operation timed out.', 'TimeoutError');
  for (const [reply, status, recorded, error] of [
    [() => Response.json({ name: 'validation_error', message: `API key ${KEY} is invalid` }, { status: 401 }), 502, 'failed', /^validation_error: API key \[key\] is invalid$/],
    [() => Response.json({ name: 'validation_error', message: 'The example.com domain is not verified' }, { status: 403 }), 502, 'failed', /domain is not verified/],
    [() => Response.json({ name: 'rate_limit_exceeded' }, { status: 429 }), 502, 'failed', /^rate_limit_exceeded$/],
    [() => { throw refused; }, 502, 'failed', /^not_connected$/],
    [() => Response.json({ name: 'application_error' }, { status: 500 }), 202, 'unknown', /^application_error$/],
    [() => new Response('bad gateway', { status: 502 }), 202, 'unknown', /^http_502$/],
    [() => Response.json({ name: 'concurrent_idempotent_requests' }, { status: 409 }), 202, 'unknown', /concurrent_idempotent_requests/],
    [() => { throw reset; }, 202, 'unknown', /^network$/],
    [() => { throw timeout; }, 202, 'unknown', /^timeout$/],
  ]) {
    const t = setup({}, reply);
    const response = await t.send();
    assert.equal(response.status, status, String(error));
    assert.equal(response.data.record.status, recorded);
    assert.match(response.data.record.error, error);
    assert.equal(t.calls.length, 1, 'no automatic retry');
    if (recorded === 'unknown') assert.match(response.data.notice, /may have been sent/);
    else assert.match(response.data.error, /nothing was sent/);
    assert.equal(t.events.at(-1).event, recorded === 'failed' ? 'send_failed' : 'send_unknown');
    assert.equal((await t.sent()).items[0].status, recorded);
    assertKeyKept(t);
  }
});

test('providers are tried in order; only a definite refusal moves on to the next one', async () => {
  const message = { from: 'hello@example.com', to: ['alex@example.org'], cc: [], bcc: [], subject: 'Hi', text: 'Hi', headers: {} };
  const tried = [];
  const provider = (name, result) => ({ name, credential: /./, send: async ({ credential, idempotencyKey }) => {
    tried.push([name, credential, idempotencyKey]);
    if (result instanceof Error) throw result;
    return result;
  } });
  const refused = Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
  const run = (providers, credentials = { one: 'k1', two: 'k2' }) => { tried.length = 0; return deliver(providers, credentials, message, 'send-key', fetch); };
  let result = await run([provider('one', { status: 403, name: 'validation_error' }), provider('two', { status: 200, id: 'second' })]);
  assert.deepEqual([result.status, result.provider, result.providerId, result.attempts.length], ['sent', 'two', 'second', 2]);
  assert.deepEqual(tried, [['one', 'k1', 'send-key'], ['two', 'k2', 'send-key']]);
  result = await run([provider('one', refused), provider('two', { status: 200, id: 'second' })]);
  assert.equal(result.status, 'sent');
  for (const ambiguous of [{ status: 503 }, { status: 408 }, new DOMException('slow', 'TimeoutError'), new TypeError('fetch failed')]) {
    result = await run([provider('one', ambiguous), provider('two', { status: 200, id: 'second' })]);
    assert.deepEqual([result.status, tried.length], ['unknown', 1]);
  }
  result = await run([provider('one', { status: 422 }), provider('two', { status: 401 })]);
  assert.deepEqual([result.status, result.provider, result.error], ['failed', 'two', 'http_401']);
  result = await run([provider('one', { status: 200, id: 'x' }), provider('two', { status: 200 })], { two: 'k2' });
  assert.deepEqual([result.provider, tried.map((t) => t[0])], ['two', ['two']], 'a provider without a credential is skipped');
});

test('replies and follow-ups thread on the IDs recipients saw', async () => {
  const t = setup();
  await t.receive({ messageId: '<orig@example.org>', references: ['<root@example.org>', '<mid@example.org>'], from: { value: [{ name: 'Alex', address: 'alex@example.org' }] },
    replyTo: { value: [{ address: 'replies@example.org' }] }, to: { value: [{ address: 'hello@example.com' }] }, recipients: ['hello@example.com'], subject: 'Plans', text: 'Hi' });
  const [original] = await t.inbox();
  const reply = (await t.send({ review: true, inReplyTo: original.id })).data.message;
  assert.equal(reply.replyingTo, 'Plans');
  // Mail stored without a subject, as older versions or other stores may hold it, is named as the reader names it.
  await t.receive({ messageId: '<blank@example.org>', subject: 'Blank', text: 'x' });
  const blank = (await t.inbox()).find((m) => m.subject === 'Blank');
  t.store.data.set('msg/' + blank.id, { ...t.store.data.get('msg/' + blank.id), subject: '' });
  assert.equal((await t.send({ review: true, inReplyTo: blank.id })).data.message.replyingTo, '(no subject)');
  t.store.data.set('msg/' + blank.id, { ...t.store.data.get('msg/' + blank.id), subject: ' \t ' });
  assert.equal((await t.send({ review: true, inReplyTo: blank.id })).data.message.replyingTo, '(no subject)', 'a subject of only spaces');
  assert.deepEqual(reply.headers, { 'In-Reply-To': '<orig@example.org>', References: '<root@example.org> <mid@example.org> <orig@example.org>' });
  const { record } = (await t.send({ inReplyTo: original.id, subject: 'Re: Plans', text: 'Sounds good.' })).data;
  assert.deepEqual(t.calls[0].body.headers, { 'Message-ID': record.messageId, 'In-Reply-To': '<orig@example.org>', References: '<root@example.org> <mid@example.org> <orig@example.org>' });
  assert.equal(record.inReplyTo, original.id);

  // Before its copy returns, a follow-up can only use the ID we generated.
  let follow = (await t.send({ review: true, inReplyTo: record.id })).data.message;
  assert.equal(follow.headers['In-Reply-To'], record.messageId);
  // The copy brings the ID that delivery assigned; follow-ups then reply to it and reference both.
  await t.receive({ messageId: '<ses-1@delivery.example.test>', from: one('hello@example.com', 'Morgan'), to: one('alex@example.org'), recipients: ['hello@example.com'],
    subject: 'Re: Plans', text: 'Sounds good.\n', dmarc: dmarcPass() });
  follow = (await t.send({ review: true, inReplyTo: record.id })).data.message;
  assert.deepEqual(follow.headers, { 'In-Reply-To': '<ses-1@delivery.example.test>',
    References: `<root@example.org> <mid@example.org> <orig@example.org> ${record.messageId} <ses-1@delivery.example.test>` });

  // Stored IDs come from senders: anything that is not one clean ID is dropped, never copied into a header.
  await t.receive({ messageId: '<a@example.org>\r\nBcc: victim@example.net', references: 'junk\r\nX-Injected: 1 <ok@example.org>', subject: 'Odd', text: 'x' });
  const odd = (await t.inbox()).find((m) => m.subject === 'Odd');
  assert.deepEqual((await t.send({ review: true, inReplyTo: odd.id })).data.message.headers, { References: '<ok@example.org>' });
  // Long threads keep the first ID and the 19 most recent.
  await t.receive({ messageId: '<last@example.org>', references: Array.from({ length: 30 }, (_, i) => `<r${i}@example.org>`).join(' '), subject: 'Long', text: 'x' });
  const long = (await t.inbox()).find((m) => m.subject === 'Long');
  const references = (await t.send({ review: true, inReplyTo: long.id })).data.message.headers.References.split(' ');
  assert.equal(references.length, 20);
  assert.deepEqual([references[0], references[1], references.at(-1)], ['<r0@example.org>', '<r12@example.org>', '<last@example.org>']);
});

test('the returning Bcc copy records the delivered Message-ID; nothing else can reach Sent', async () => {
  const t = setup();
  const { record } = (await t.send({ to: 'Alex <alex@example.org>', cc: 'riley@example.org', subject: 'Plans', text: 'Line one  \nLine two\n' })).data;
  const copy = { messageId: '<ses-1@delivery.example.test>', from: { value: [{ name: 'Morgan', address: 'HELLO@example.com' }] },
    to: { value: [{ address: 'alex@example.org' }] }, cc: { value: [{ name: 'Riley', address: 'riley@example.org' }] }, recipients: ['hello@example.com'],
    subject: 'Plans', text: 'Line one\r\nLine two\r\n', spf: { result: 'pass' }, dkim: { result: 'pass' }, dmarc: dmarcPass() };
  const spoofs = [
    { ...copy, dmarc: { status: { result: 'fail', header: { from: 'example.com' } } } }, { ...copy, dmarc: undefined },
    // DMARC passed, but for a domain the sender controls, or without saying for which domain.
    { ...copy, dmarc: dmarcPass('evil.example') }, { ...copy, dmarc: dmarcPass('ample.com') }, { ...copy, dmarc: { status: { result: 'pass' } } },
    // A display name that looks like our address never counts; only the parsed address does.
    { ...copy, from: one('attacker@evil.example', '<hello@example.com>'), dmarc: dmarcPass('evil.example') },
    { ...copy, from: one('attacker@evil.example', '=?utf-8?q?=3Chello=40example.com=3E?='), dmarc: dmarcPass('evil.example') },
    { ...copy, from: one('other@example.com', 'hello@example.com') },
    { ...copy, from: { value: [{ address: 'hello@example.com' }, { address: 'attacker@evil.example' }] } },
    // Unparsed text, as stored by older versions, never matches.
    { ...copy, from: 'Morgan <hello@example.com>' }, { ...copy, to: 'alex@example.org', cc: 'riley@example.org' },
    { ...copy, to: one('other@example.net', '<alex@example.org>') },
    { ...copy, subject: 'Plans!' }, { ...copy, cc: undefined }, { ...copy, to: { value: [{ address: 'alex@example.org' }, { address: 'extra@example.org' }] } },
    { ...copy, text: 'Line one\nLine 2' }, { ...copy, messageId: undefined }, { ...copy, messageId: '<ses-1@delivery.example.test>\r\nX: 1' },
  ];
  for (const [n, spoof] of spoofs.entries()) assert.equal((await t.receive({ ...spoof, messageId: spoof.messageId && spoof.messageId.replace('ses-1', 'spoof-' + n) })).status, 200);
  assert.equal((await t.inbox()).length, spoofs.length, 'every near match is ordinary mail');
  assert.equal((await t.sent()).items[0].deliveredMessageId, undefined);

  assert.equal((await t.receive(copy)).status, 200);
  assert.equal((await t.receive(copy)).status, 200, 'a provider retry of the copy');
  assert.equal((await t.inbox()).length, spoofs.length, 'the copy is not in the inbox');
  const [entry] = (await t.sent()).items;
  assert.deepEqual([entry.id, entry.status, entry.confirmedBy, entry.deliveredMessageId, entry.auth],
    [record.id, 'sent', 'unsigned-copy', '<ses-1@delivery.example.test>', { spf: 'pass', dkim: 'pass', dmarc: 'pass' }]);
  // One record takes one copy: a second, different copy is ordinary mail.
  await t.receive({ ...copy, messageId: '<ses-2@delivery.example.test>' });
  assert.equal((await t.inbox()).length, spoofs.length + 1);

  // Copies arriving after an hour, or for a send the provider refused, stay in the inbox.
  const late = setup();
  await late.send({ subject: 'Plans', text: 'Line one\nLine two', to: 'alex@example.org', cc: 'riley@example.org' });
  late.tick(3_600_001);
  await late.receive(copy);
  assert.equal((await late.inbox()).length, 1);
  const refused = setup({}, () => Response.json({ name: 'validation_error' }, { status: 422 }));
  await refused.send({ subject: 'Plans', text: 'Line one\nLine two', to: 'alex@example.org', cc: 'riley@example.org' });
  await refused.receive(copy);
  assert.equal((await refused.inbox()).length, 1);
  // Without a signing key the copy is unsigned: it records the delivered Message-ID, but an unconfirmed send stays
  // unconfirmed, since anyone holding the hook URL could have posted it. Signed copies are tested below.
  const unsure = setup({}, () => Response.json({}, { status: 500 }));
  await unsure.send({ subject: 'Plans', text: 'Line one\nLine two', to: 'alex@example.org', cc: 'riley@example.org' });
  await unsure.receive(copy);
  const unsureEntry = (await unsure.sent()).items[0];
  assert.deepEqual([(await unsure.inbox()).length, unsureEntry.status, unsureEntry.confirmedBy, unsureEntry.deliveredMessageId],
    [0, 'unknown', 'unsigned-copy', '<ses-1@delivery.example.test>']);
  // Without sending configured, every message is ordinary mail.
  const off = setup({ MAIL_SEND_FROM: '' });
  await off.receive(copy);
  assert.equal((await off.inbox()).length, 1);
  // A subdomain sender: mailauth reports the organizational domain.
  const sub = setup({ MAIL_SEND_FROM: 'hello@mail.example.com' });
  await sub.send({ subject: 'Plans', text: 'Line one\nLine two', to: 'alex@example.org', cc: 'riley@example.org' });
  await sub.receive({ ...copy, from: one('hello@mail.example.com') });
  assert.equal((await sub.sent()).items[0].deliveredMessageId, '<ses-1@delivery.example.test>');
});

test('a forged copy cannot confirm an unconfirmed send, whether or not the Bcc copy is on', async () => {
  for (const copySelf of ['on', 'off']) {
    const t = setup({ MAIL_SEND_COPY_SELF: copySelf }, () => Response.json({}, { status: 500 }));
    await t.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' });
    for (const name of ['<hello@example.com>', '=?utf-8?q?=3Chello=40example.com=3E?=', '=?UTF-8?B?PGhlbGxvQGV4YW1wbGUuY29tPg==?=']) {
      const forged = { messageId: '<forged-' + name.length + '@evil.example>', from: one('attacker@evil.example', name), to: one('alex@example.org'),
        subject: 'Plans', text: 'Line one', dmarc: dmarcPass('evil.example') };
      assert.equal((await t.receive(forged)).status, 200);
    }
    const [entry] = (await t.sent()).items;
    assert.deepEqual([entry.status, entry.deliveredMessageId], ['unknown', undefined], copySelf);
    assert.equal((await t.inbox()).length, 3, 'forged copies are ordinary mail');
  }
});

test('with MAIL_HOOK_SIGNING_KEY set only a signed copy confirms a send; without it a copy records its Message-ID and confirms nothing', async () => {
  const copy = { messageId: '<ses-s@delivery.example.test>', from: one('hello@example.com'), to: one('alex@example.org'), subject: 'Plans', text: 'Line one', dmarc: dmarcPass() };
  const body = JSON.stringify(copy);
  const signature = createHmac('sha256', 'test-signing-key').update(body).digest('hex');
  const t = setup({ MAIL_HOOK_SIGNING_KEY: 'test-signing-key' }, () => Response.json({}, { status: 500 }));
  await t.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' });
  assert.equal((await t.receive(copy)).status, 401, 'an unsigned copy is refused before it is read');
  assert.equal((await t.call('/hook/test-hook-secret', { method: 'POST', body, headers: { 'X-Webhook-Signature': signature } })).status, 200);
  let [entry] = (await t.sent()).items;
  assert.deepEqual([entry.status, entry.confirmedBy, entry.deliveredMessageId, entry.auth], ['sent', 'signed-copy', '<ses-s@delivery.example.test>', { dmarc: 'pass', signed: true }]);
  assert.equal((await t.inbox()).length, 0);
  // A signed copy that arrives before the provider's unclear answer still proves delivery.
  const early = setup({ MAIL_HOOK_SIGNING_KEY: 'test-signing-key' }, async () => {
    assert.equal((await early.call('/hook/test-hook-secret', { method: 'POST', body, headers: { 'X-Webhook-Signature': signature } })).status, 200);
    return Response.json({}, { status: 500 });
  });
  assert.equal((await early.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' })).data.record.status, 'sent');

  // The check itself, should an unsigned copy ever reach it while a key is set.
  const request = (headers = {}) => new Request(SITE + '/mail/hook/x', { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body });
  const unsigned = await readIncoming(request());
  const signed = await readIncoming(request({ 'X-Webhook-Signature': signature }), 'test-signing-key');
  const fresh = setup({ MAIL_HOOK_SIGNING_KEY: 'test-signing-key' }, () => Response.json({}, { status: 500 }));
  await fresh.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' });
  const sender = createSender({ store: () => fresh.store, setting: (k) => fresh.settings[k] ?? '', now: () => Date.parse('2026-12-01T12:00:00Z'), fetch: null });
  assert.equal(await sender.claimCopy(fresh.store, unsigned), false);
  assert.equal(await sender.claimCopy(fresh.store, signed), true);

  // Without a key nothing is signed. The copy records the delivered Message-ID and its unsigned results, says it was
  // unsigned, and leaves the provider's status alone: a forged copy cannot turn an unconfirmed send green.
  const keyless = setup({}, () => Response.json({}, { status: 500 }));
  await keyless.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' });
  assert.equal((await keyless.receive(copy)).status, 200);
  [entry] = (await keyless.sent()).items;
  assert.deepEqual([entry.status, entry.confirmedBy, entry.deliveredMessageId, entry.auth], ['unknown', 'unsigned-copy', '<ses-s@delivery.example.test>', { dmarc: 'pass' }]);
  assert.equal((await keyless.call('/api/sent/' + entry.id)).data.confirmedBy, 'unsigned-copy');
  assert.equal((await keyless.inbox()).length, 0);
  // Nor when it arrives before the provider's answer.
  const racing = setup({}, async () => {
    assert.equal((await racing.receive(copy)).status, 200);
    return Response.json({}, { status: 500 });
  });
  const raced = (await racing.send({ subject: 'Plans', text: 'Line one', to: 'alex@example.org' })).data.record;
  assert.deepEqual([raced.status, raced.confirmedBy, raced.deliveredMessageId], ['unknown', 'unsigned-copy', '<ses-s@delivery.example.test>']);
});

test('Reply goes to the parsed Reply-To or From address, never to an address-like display name', async () => {
  const t = setup();
  await t.receive({ messageId: '<f1@evil.example>', from: one('attacker@evil.example', '<hello@example.com>'), subject: 'Forged name', text: 'x' });
  await t.receive({ messageId: '<f2@evil.example>', from: one('attacker@evil.example', '=?utf-8?q?=3Chello=40example.com=3E?='), subject: 'Encoded name', text: 'x' });
  await t.receive({ messageId: '<r1@example.org>', from: one('alex@example.org', 'Alex'), replyTo: { value: [{ name: '<boss@example.org>', address: 'replies@example.org' }, { address: 'team@example.org' }] }, subject: 'Reply-To', text: 'x' });
  const open = async (subject) => (await t.call('/api/messages/' + (await t.inbox()).find((m) => m.subject === subject).id)).data;
  assert.equal(replyAddresses(await open('Forged name')), 'attacker@evil.example');
  assert.equal(replyAddresses(await open('Encoded name')), 'attacker@evil.example');
  assert.equal(replyAddresses(await open('Reply-To')), 'replies@example.org, team@example.org');
  // Messages stored before addresses were parsed get an empty To rather than a guess from the display text.
  assert.equal(replyAddresses({ from: '<hello@example.com> <attacker@evil.example>' }), '');
  const page = await (await t.call('')).data;
  assert.ok(page.includes(String(replyAddresses)), 'the reader uses the same function');
});

test('a DMARC pass vouches for the domain of the one parsed From address, or a parent of it at a dot; never a display name', async () => {
  const t = setup();
  const cases = {
    'Display name': { from: one('attacker@evil.example', 'PayPal <service@paypal.com>'), dmarc: dmarcPass('evil.example') },
    'Two From addresses': { from: { value: [{ address: 'service@paypal.com' }, { address: 'attacker@evil.example' }] }, dmarc: dmarcPass('paypal.com') },
    'Subdomain': { from: one('alex@Mail.Example.org'), dmarc: dmarcPass('example.org') },
    'Not aligned': { from: one('service@paypal.com'), dmarc: dmarcPass('evil.example') },
    'Not at a dot': { from: one('service@example.com'), dmarc: dmarcPass('ample.com') },
    'Look-alike': { from: one('service@p\u0430ypal.com'), dmarc: dmarcPass('p\u0430ypal.com') },
    'No DMARC domain': { from: one('alex@example.org'), dmarc: { status: { result: 'pass' } } },
  };
  for (const [subject, fields] of Object.entries(cases)) await t.receive({ messageId: `<${subject.replace(/\W/g, '')}@example.test>`, subject, text: 'x', ...fields });
  const list = await t.inbox();
  const found = {};
  for (const subject of Object.keys(cases)) found[subject] = alignedDomain((await t.call('/api/messages/' + list.find((m) => m.subject === subject).id)).data);
  assert.deepEqual(found, { 'Display name': 'evil.example', 'Two From addresses': '', 'Subdomain': 'mail.example.org', 'Not aligned': '',
    'Not at a dot': '', 'Look-alike': 'p\u0430ypal.com', 'No DMARC domain': '' });
  // Mail stored before addresses and the DMARC domain were recorded vouches for nothing.
  assert.equal(alignedDomain({ from: 'Alex <alex@example.org>', auth: { dmarc: 'pass', signed: true } }), '');
  assert.equal(alignedDomain({ addresses: { from: ['alex@example.org'] }, dmarcDomain: 'org' }), '', 'a top-level domain alone is not enough');
  const page = await (await t.call('')).data;
  assert.ok(page.includes(String(alignedDomain)), 'the reader uses the same function');
});

// Storage fails right after the provider answers, so the record stays pending. The returned function repairs storage.
function breakAfterContent(t) {
  let broken = false;
  const set = t.store.setJSON;
  t.store.setJSON = async (key, ...args) => {
    if (broken && key === 'sent/index') throw new Error('private storage detail');
    if (key.startsWith('sent/sent-')) broken = true;
    return set(key, ...args);
  };
  return () => { t.store.setJSON = set; };
}

test('a result that could not be saved is completed by a repeat with the same key, which asks the provider once', async () => {
  const t = setup({}, () => Response.json({ id: 'provider-first' }));
  await t.receive({ messageId: '<m2@example.org>', references: '<m1@example.org>', from: one('alex@example.org'), subject: 'Plans', text: 'x' });
  const inReplyTo = (await t.inbox())[0].id;
  const repair = breakAfterContent(t);
  // PostgreSQL returns stored JSON with its keys reordered; the repeat must still be the same request.
  const get = t.store.get;
  t.store.get = async (key, ...args) => {
    const value = await get(key, ...args);
    if (value && key.startsWith('sent/sent-')) value.headers = Object.fromEntries(Object.entries(value.headers).reverse());
    return value;
  };
  const key = 'unsaved-key-0123456789';
  const response = await t.send({ key, inReplyTo });
  assert.deepEqual([response.status, response.headers.get('Retry-After')], [503, '60']);
  assert.match(response.data.error, /^The message was sent, but its record could not be saved\. Send it again in a minute/);
  assert.equal(response.data.record.status, 'pending');
  assert.deepEqual(t.events.slice(-2).map((e) => e.event), ['mail_sent', 'storage_unavailable']);
  repair();
  // Within a minute the first attempt may still be running: nothing is asked again.
  const early = await t.send({ key, inReplyTo });
  assert.deepEqual([early.status, early.data.duplicate, early.data.record.status], [202, true, 'pending']);
  assert.match(early.data.notice, /still being sent/);
  assert.equal(t.calls.length, 1);
  t.tick(60_000);
  const repeats = await Promise.all([1, 2, 3].map(() => t.send({ key, inReplyTo })));
  assert.equal(t.calls.length, 2, 'one repeat at a time asks the provider');
  // The repeat that asked has a new answer, so it is not reported as a copy of an earlier one.
  assert.deepEqual(repeats.filter((r) => !r.data.duplicate).map((r) => [r.status, r.data.record.status]), [[200, 'sent']]);
  assert.equal(t.calls[1].init.body, t.calls[0].init.body, 'the same request, built from the stored message');
  assert.equal(t.calls[1].init.headers['Idempotency-Key'], t.calls[0].init.headers['Idempotency-Key']);
  const done = await t.send({ key, inReplyTo });
  assert.deepEqual([done.status, done.data.duplicate, done.data.record.status, done.data.record.providerId], [200, true, 'sent', 'provider-first']);
  assert.equal(t.calls.length, 2);
  assertKeyKept(t);
});

test('a repeat resolves an unsaved refusal to failed, keeps a result saved meanwhile, and stops asking after a day', async () => {
  const key = 'refused-key-0123456789';
  const t = setup({}, () => Response.json({ name: 'validation_error', message: 'The example.com domain is not verified' }, { status: 403 }));
  const repair = breakAfterContent(t);
  const response = await t.send({ key });
  assert.equal(response.status, 503);
  assert.match(response.data.error, /^The provider refused the message, so nothing was sent, and its record could not be saved\./);
  repair();
  assert.equal((await t.sent()).items[0].status, 'pending');
  t.tick(60_000);
  const again = await t.send({ key });
  assert.deepEqual([again.status, again.data.record.status], [502, 'failed']);
  assert.match(again.data.error, /nothing was sent/);
  assert.equal((await t.sent()).items[0].status, 'failed');
  assert.equal(t.calls.length, 2);

  // A repeat never replaces a result saved meanwhile, for example by a slow first attempt.
  const meanwhile = setup({}, async (n) => {
    if (n === 1) return Response.json({ id: 'provider-first' });
    const [entry] = await meanwhile.store.get('sent/index');
    await meanwhile.store.setJSON('sent/index', [{ ...entry, status: 'sent', providerId: 'provider-first' }]);
    return Response.json({ name: 'concurrent_idempotent_requests' }, { status: 409 });
  });
  const repairMeanwhile = breakAfterContent(meanwhile);
  assert.equal((await meanwhile.send({ key })).status, 503);
  repairMeanwhile();
  meanwhile.tick(60_000);
  const kept = await meanwhile.send({ key });
  assert.deepEqual([kept.status, kept.data.record.status, kept.data.record.providerId], [200, 'sent', 'provider-first']);

  // Without a repeat, the record stays pending only while the provider keeps the idempotency key.
  const late = setup();
  const repairLate = breakAfterContent(late);
  assert.equal((await late.send({ key })).status, 503);
  repairLate();
  late.tick(23 * 3_600_000);
  const [entry] = (await late.sent()).items;
  assert.deepEqual([entry.status, entry.error], ['unknown', 'not_saved']);
  const repeat = await late.send({ key });
  assert.deepEqual([repeat.status, repeat.data.record.status], [202, 'unknown']);
  assert.equal(late.calls.length, 1, 'never asked again once the provider may have forgotten the key');

  // A record whose message was never stored was never sent.
  const unstored = setup();
  const set = unstored.store.setJSON;
  let down = false;
  unstored.store.setJSON = async (k, ...args) => {
    if (k.startsWith('sent/sent-')) down = true;
    if (down) throw new Error('private storage detail');
    return set(k, ...args);
  };
  assert.equal((await unstored.send({ key })).status, 503);
  unstored.store.setJSON = set;
  unstored.tick(60_000);
  const resolved = await unstored.send({ key });
  assert.deepEqual([resolved.status, resolved.data.record.status, resolved.data.record.error], [502, 'failed', 'storage']);
  assert.equal(resolved.data.error, 'The message could not be stored, so nothing was sent.');
  assert.equal(unstored.calls.length, 0);
});

test('a repeat must carry the same Resend key: another key could belong to another account', async () => {
  const other = 're_fictional_other_key_0123456789';
  const t = setup();
  const repair = breakAfterContent(t);
  const key = 'same-provider-key-0123456789';
  assert.equal((await t.send({ key })).status, 503);
  repair();
  t.tick(61_000);
  const refused = await t.send({ key, credentials: { resend: other } });
  assert.equal(refused.status, 409);
  assert.equal(refused.data.error, 'Use the same Resend key as the first attempt. A different key could send this message twice.');
  assert.equal(t.calls.length, 1, 'Resend is not called with the other key');
  // The refusal does not hold up a repeat with the right key.
  const again = await t.send({ key });
  assert.deepEqual([again.status, again.data.duplicate, again.data.record.status], [200, false, 'sent']);
  assert.deepEqual(t.calls.map((c) => c.init.headers.Authorization), ['Bearer ' + KEY, 'Bearer ' + KEY]);
  // Only a one-way check of the key is stored, and it never leaves the server.
  assert.match((await t.store.get('sent/index'))[0].keyCheck, /^[0-9a-f]{64}$/);
  assert.equal((await t.sent()).items.length, 1);
  assert.equal((await t.call('/api/sent/' + again.data.record.id)).status, 200);
  assert.ok(!t.responses.some((r) => r.includes('keyCheck')));
  assertKeyKept(t);
  assertKeyKept(t, other);
});

test('addresses compare in ASCII only: a Kelvin sign never stands in for k', async () => {
  const K = '\u212A'; // KELVIN SIGN, which Unicode lowercasing turns into k
  assert.equal(K.toLowerCase(), 'k');
  const t = setup({ MAIL_SEND_FROM: 'desk@desk.example' });
  const refused = await t.send({ to: `des${K}@example.org` });
  assert.equal(refused.status, 400);
  assert.match(refused.data.error, /^To address 1 is not a valid email address/);
  assert.equal(t.calls.length, 0);
  assert.deepEqual(sendSettings((k) => ({ MAIL_SEND_FROM: 'desk@desk.example', MAIL_DOMAIN: `DES${K}.EXAMPLE` })[k] ?? ''), { invalid: 'MAIL_SEND_FROM' });

  await t.send({ to: 'desk@example.org', subject: 'Plans', text: 'Line one' });
  const copy = { messageId: '<ses-k@delivery.example.test>', from: one('desk@desk.example'), to: one('desk@example.org'),
    subject: 'Plans', text: 'Line one', dmarc: dmarcPass('desk.example') };
  const lookalikes = [{ ...copy, from: one(`des${K}@desk.example`) }, { ...copy, from: one(`DES${K}@DES${K}.EXAMPLE`) },
    { ...copy, to: one(`des${K}@example.org`) }, { ...copy, dmarc: dmarcPass(`des${K}.example`) }];
  for (const [n, lookalike] of lookalikes.entries()) assert.equal((await t.receive({ ...lookalike, messageId: `<kelvin-${n}@delivery.example.test>` })).status, 200);
  assert.equal((await t.inbox()).length, lookalikes.length, 'each look-alike is ordinary mail');
  assert.equal((await t.sent()).items[0].deliveredMessageId, undefined);
  // ASCII letters still compare without case.
  await t.receive({ ...copy, from: one('DESK@Desk.Example'), dmarc: dmarcPass('DESK.example') });
  assert.equal((await t.sent()).items[0].deliveredMessageId, '<ses-k@delivery.example.test>');
});

test('PostgreSQL keeps sent records in its state table with versioned writes; received mail keys stay off that path', async () => {
  const calls = [];
  const store = createPostgresStore({ query: async (sql, params) => { calls.push(params); return { rowCount: 1, rows: [{ value: [], revision: 7 }] }; } });
  assert.deepEqual(await store.setJSON('sent/index', [{ subject: 'Bad\u0000subject\ud800' }], { onlyIfNew: true }), { modified: true, etag: '7' });
  assert.ok(!calls[0][1].includes('\\u0000') && !/\\ud800/i.test(calls[0][1]), 'jsonb never receives U+0000 or an unpaired surrogate');
  assert.deepEqual(await store.getWithMetadata('sent/index'), { data: [], etag: '7' });
  await assert.rejects(store.setJSON('msg/mail-000000000001', {}), TypeError);
  await assert.rejects(store.getWithMetadata('index'), TypeError);
});
