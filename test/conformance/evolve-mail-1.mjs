// Conformance checks for the evolve-mail/1 reader contract (docs/evolve-mail-1.md). They speak only HTTP, so any server
// can be checked: this JavaScript inbox today, a Rust node later. Without a webhook secret they only read. They never
// send mail: send checks use review, or requests the server must refuse before it calls a provider.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';

const API = 'evolve-mail/1';
const UNLISTED = 'https://unlisted.example.test';

/**
 * Registers the checks with node:test.
 * - base: where the inbox is, such as https://mail.example.com (the checks add /mail/api/...).
 * - password: a Bearer credential with the admin role.
 * - hook: optional webhook secret (this server's Forward Email format). With it, fictional messages are delivered,
 *   paged and deleted again.
 * - readerOrigin: optional origin the server lists in MAIL_READER_ORIGINS, to check cross-origin answers.
 */
export function conformance({ base, password, hook = '', readerOrigin = '', label = API, fetch = globalThis.fetch }) {
  const root = base.replace(/\/+$/, '') + '/mail/api/';
  const call = (path, { auth = password, headers = {}, ...init } = {}) =>
    fetch(root + path, { ...init, headers: { ...(auth ? { Authorization: 'Bearer ' + auth } : {}), ...headers } });
  const body = async (response) => {
    assert.match(response.headers.get('content-type') ?? '', /^application\/json/, 'every API answer is JSON');
    assert.match(response.headers.get('cache-control') ?? '', /no-store/, 'every API answer is no-store');
    return response.json();
  };
  const expectError = async (response, status) => {
    assert.equal(response.status, status);
    const data = await body(response);
    assert.equal(typeof data.error, 'string', 'errors are JSON with an error string');
    return data;
  };
  const post = (path, json, headers = {}) => call(path, { method: 'POST', body: JSON.stringify(json), headers: { 'Content-Type': 'application/json', ...headers } });
  let info = null;
  const has = (feature) => !!info?.features.includes(feature);

  test(`${label}: discovery says what the server speaks, without a password`, async () => {
    const response = await call('info', { auth: '' });
    if (response.status === 404) { info = { api: API, features: [] }; return; }
    assert.equal(response.status, 200);
    info = await body(response);
    assert.equal(info.api, API);
    assert.equal(typeof info.software, 'string');
    assert.equal(typeof info.version, 'string');
    assert.ok(Array.isArray(info.features) && info.features.every((f) => typeof f === 'string'));
  });

  test(`${label}: mail needs the password`, async () => {
    for (const path of ['messages', 'messages/conformance-missing', 'session', 'sent']) {
      await expectError(await call(path, { auth: '' }), 401);
      await expectError(await call(path, { auth: 'not-the-password-' + randomUUID() }), 401);
    }
  });

  test(`${label}: session, status and unknown paths`, async () => {
    const session = await call('session');
    assert.equal(session.status, 200);
    assert.equal((await body(session)).role, 'admin', 'the conformance credential is an admin');
    const status = await call('status');
    assert.equal(status.status, 200);
    assert.equal(typeof await body(status), 'object');
    await expectError(await call('conformance-unknown-path'), 404);
    await expectError(await call('messages/conformance-missing'), 404);
  });

  // Fictional messages, delivered only when the webhook secret is given and deleted again by the last check.
  const delivered = [];
  test(`${label}: delivered messages are listed newest first and open`, async (t) => {
    if (hook) {
      const run = randomUUID().slice(0, 8);
      for (let n = 1; n <= 3; n++) {
        const response = await fetch(base.replace(/\/+$/, '') + '/mail/hook/' + hook, { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ messageId: `<conformance-${run}-${n}@example.test>`, from: { value: [{ address: 'sender@example.test', name: 'Conformance' }], text: 'Conformance <sender@example.test>' },
            to: { value: [{ address: 'inbox@example.test' }], text: 'inbox@example.test' }, subject: `${API} conformance ${run} ${n}`, text: `Fictional message ${n}.` }) });
        assert.equal(response.status, 200, 'the webhook accepts a parsed message');
        delivered.push(`${API} conformance ${run} ${n}`);
      }
    }
    const response = await call('messages');
    assert.equal(response.status, 200);
    const list = await body(response);
    assert.ok(Array.isArray(list), 'without paging parameters the list is an array');
    for (const m of list) {
      assert.equal(typeof m.id, 'string');
      assert.equal(typeof m.receivedAt, 'number');
      assert.equal(typeof m.subject, 'string');
    }
    for (let i = 1; i < list.length; i++) assert.ok(list[i - 1].receivedAt >= list[i].receivedAt, 'newest first');
    for (const subject of delivered) assert.ok(list.some((m) => m.subject === subject), 'a delivered message is listed');
    if (!list.length) return t.skip('the inbox is empty; give a webhook secret to check opening a message');
    const one = await call('messages/' + encodeURIComponent(list[0].id));
    assert.equal(one.status, 200);
    const message = await body(one);
    assert.equal(message.id, list[0].id);
    assert.equal(typeof message.text, 'string');
  });

  test(`${label}: cursor paging returns every message once, in order`, async (t) => {
    if (!has('cursor')) return t.skip('no cursor feature');
    const all = (await body(await call('messages'))).map((m) => m.id);
    const seen = [];
    let before = null;
    for (let pages = 0; pages <= all.length; pages++) {
      const response = await call('messages?limit=2' + (before ? '&before=' + encodeURIComponent(before) : ''));
      assert.equal(response.status, 200);
      const page = await body(response);
      assert.ok(Array.isArray(page.messages) && page.messages.length <= 2);
      seen.push(...page.messages.map((m) => m.id));
      before = page.next;
      if (before === null) break;
      assert.equal(typeof before, 'string');
    }
    assert.deepEqual(seen, all);
    for (const bad of ['limit=0', 'limit=501', 'limit=two', 'before=not-a-cursor']) await expectError(await call('messages?' + bad), 400);
  });

  test(`${label}: the Sent list, and sending refused unless it is safe`, async () => {
    const sent = await call('sent');
    assert.equal(sent.status, 200);
    const list = await body(sent);
    assert.equal(typeof list.enabled, 'boolean');
    assert.ok(Array.isArray(list.items));
    const draft = { to: 'conformance@example.test', subject: `${API} conformance`, text: 'A fictional draft. Never sent.' };
    if (!has('send')) {
      await expectError(await post('send', { ...draft, review: true }), 501);
      return;
    }
    const review = await post('send', { ...draft, review: true });
    assert.equal(review.status, 200);
    const { message } = await body(review);
    assert.deepEqual([message.to, message.subject, message.text], [['conformance@example.test'], draft.subject, draft.text]);
    await expectError(await post('send', { ...draft, to: 'not an address', review: true }), 400);
    // No provider key: refused before any provider is called.
    await expectError(await post('send', draft), 400);
    // A page on another site cannot send, even with the password.
    await expectError(await post('send', { ...draft, review: true }, { Origin: UNLISTED, 'Sec-Fetch-Site': 'cross-site' }), 403);
  });

  test(`${label}: readers on other origins get answers only when listed, never with credentials`, async (t) => {
    const anyone = await call('info', { auth: '', headers: { Origin: UNLISTED } });
    if (anyone.status === 200) assert.equal(anyone.headers.get('access-control-allow-origin'), '*', 'discovery is public');
    const unlisted = await call('messages', { headers: { Origin: UNLISTED } });
    assert.equal(unlisted.headers.get('access-control-allow-origin'), null);
    const unlistedPreflight = await call('messages', { method: 'OPTIONS', auth: '', headers: { Origin: UNLISTED, 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization' } });
    assert.equal(unlistedPreflight.headers.get('access-control-allow-origin'), null);
    if (!readerOrigin) return t.skip('no readerOrigin given');
    const preflight = await call('send', { method: 'OPTIONS', auth: '', headers: { Origin: readerOrigin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization, content-type' } });
    assert.ok(preflight.status >= 200 && preflight.status < 300);
    assert.equal(preflight.headers.get('access-control-allow-origin'), readerOrigin);
    assert.match(preflight.headers.get('access-control-allow-headers') ?? '', /authorization/i);
    assert.match(preflight.headers.get('access-control-allow-methods') ?? '', /POST/);
    const listed = await call('messages', { headers: { Origin: readerOrigin } });
    assert.equal(listed.status, 200);
    assert.equal(listed.headers.get('access-control-allow-origin'), readerOrigin);
    // Password only: a listed page without it is refused, and no answer allows cookies.
    const cookieOnly = await call('messages', { auth: '', headers: { Origin: readerOrigin } });
    await expectError(cookieOnly, 401);
    assert.equal(cookieOnly.headers.get('access-control-allow-origin'), readerOrigin, 'the refusal is readable');
    for (const response of [preflight, listed, cookieOnly]) assert.equal(response.headers.get('access-control-allow-credentials'), null);
    if (has('send')) {
      const review = await post('send', { to: 'conformance@example.test', subject: 'Cross-origin review', text: 'Never sent.', review: true }, { Origin: readerOrigin, 'Sec-Fetch-Site': 'cross-site' });
      assert.equal(review.status, 200, 'a listed reader may use send');
    }
  });

  test(`${label}: delete removes a message`, async (t) => {
    if (!delivered.length) return t.skip('no webhook secret, so nothing of ours to delete');
    const list = await body(await call('messages'));
    for (const subject of delivered) {
      const { id } = list.find((m) => m.subject === subject);
      const removed = await call('messages/' + encodeURIComponent(id), { method: 'DELETE' });
      assert.equal(removed.status, 200);
      await body(removed);
      await expectError(await call('messages/' + encodeURIComponent(id)), 404);
    }
    const after = await body(await call('messages'));
    assert.ok(!after.some((m) => delivered.includes(m.subject)));
  });
}
