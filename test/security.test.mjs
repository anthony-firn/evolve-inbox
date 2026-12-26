import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createInbox } from '../src/inbox.mjs';
import { BlockList } from 'node:net';
import { AUTH_SLOTS, AUTH_WINDOW_MS, clientAddress, credential, rateLimitKey, reserveAuthentication, trustedProxies } from '../src/security.mjs';

function memory() {
  const data = new Map(); let revision = 0;
  return { data, get: async (key) => data.get(key)?.data,
    getWithMetadata: async (key) => structuredClone(data.get(key) ?? null),
    setJSON: async (key, value, condition = {}) => {
      const current = data.get(key);
      if (condition.onlyIfNew && current || condition.onlyIfMatch && condition.onlyIfMatch !== current?.etag) return { modified: false };
      const etag = String(++revision); data.set(key, { data: structuredClone(value), etag });
      return { modified: true, etag };
    },
  };
}
const secrets = { MAIL_PASSWORD: 'reader-private', MAIL_HOOK_SECRET: 'hook-private' };
const request = (password = 'wrong') => new Request('https://example.com/mail/api/messages', { headers: { Authorization: 'Bearer ' + password } });
const ip = { ip: '192.0.2.45' };

test('parallel handler instances share a strict failed-attempt budget and recover after expiry', async () => {
  const store = memory(); let clock = 1_800_000_000_000;
  const options = { store: () => store, setting: (name) => secrets[name] || '', now: () => clock, audit: () => {} };
  const handlers = [createInbox(options), createInbox(options)];
  const responses = await Promise.all(Array.from({ length: AUTH_SLOTS + 8 }, (_, i) => handlers[i % 2](request(), ip)));
  assert.equal(responses.filter((r) => r.status === 401).length, AUTH_SLOTS);
  assert.equal(responses.filter((r) => r.status === 429).length, 8);
  const blocked = await handlers[0](request(secrets.MAIL_PASSWORD), ip);
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers.get('Retry-After'), '60');
  assert.equal(blocked.headers.get('Cache-Control'), 'no-store');
  clock += AUTH_WINDOW_MS;
  assert.equal((await handlers[1](request(secrets.MAIL_PASSWORD), ip)).status, 200);
  assert.equal(store.data.size, AUTH_SLOTS);
});

test('successful authentication releases its slot; request headers cannot spoof the platform IP', async () => {
  const store = memory();
  const handle = createInbox({ store: () => store, setting: (name) => secrets[name] || '', audit: () => {} });
  for (let i = 0; i < AUTH_SLOTS + 5; i++) assert.equal((await handle(request(secrets.MAIL_PASSWORD), ip)).status, 200);
  for (let i = 0; i < AUTH_SLOTS; i++) {
    const req = request(); req.headers.set('X-Forwarded-For', `192.0.2.${i}`);
    assert.equal((await handle(req, ip)).status, 401);
  }
  assert.equal((await handle(request(), ip)).status, 429);
  // Valid inbound delivery remains independent of reader lockout.
  const delivery = new Request('https://example.com/mail/hook/' + secrets.MAIL_HOOK_SECRET, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  // This minimal store cannot maintain an inbox index; authorization gets past 404.
  assert.notEqual((await handle(delivery, ip)).status, 404);
});

test('behind a trusted reverse proxy each client has its own failed-attempt budget', async () => {
  const store = memory();
  const handle = createInbox({ store: () => store, setting: (name) => secrets[name] || '', audit: () => {} });
  const proxies = trustedProxies('127.0.0.1, 172.16.0.0/12');
  // The proxy appends the address it saw, so what a client sends itself stays on the left.
  const via = (password, forwarded, peer = '172.18.0.1') => handle(request(password), { ip: clientAddress(peer, forwarded, proxies) });
  for (let i = 0; i < AUTH_SLOTS; i++) assert.equal((await via('wrong', '203.0.113.9')).status, 401);
  assert.equal((await via('wrong', '198.51.100.7, 203.0.113.9')).status, 429);
  assert.equal((await via(secrets.MAIL_PASSWORD, '198.51.100.7')).status, 200);
  // Unset (the default), every client behind the proxy shares the proxy's budget, as before.
  for (let i = 0; i < AUTH_SLOTS; i++) await handle(request(), { ip: clientAddress('172.18.0.1', '203.0.113.9', null) });
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), { ip: clientAddress('172.18.0.1', '198.51.100.7', null) })).status, 429);
});

test('an IPv6 client is budgeted by its /48; an IPv4-mapped address counts as IPv4; anything else is unknown', async () => {
  for (const same of ['2001:db8:1:2:3:4:5:6', '2001:DB8:1:ffff::ffff', '2001:0db8:0001:0000:0000:0000:0000:0001', '2001:db8:1:2:3:4:192.0.2.1']) {
    assert.equal(rateLimitKey(same), '2001:db8:1::/48', same);
  }
  assert.equal(rateLimitKey('2001:db8:2::1'), '2001:db8:2::/48');
  assert.equal(rateLimitKey('2001:db8::'), '2001:db8:0::/48');
  assert.equal(rateLimitKey('::1'), '0:0:0::/48');
  assert.equal(rateLimitKey('fe80::1%eth0'), 'fe80:0:0::/48');
  for (const mapped of ['::ffff:192.0.2.45', '::FFFF:192.0.2.45', '::ffff:c000:22d', '0:0:0:0:0:ffff:c000:022d', '192.0.2.45']) assert.equal(rateLimitKey(mapped), '192.0.2.45', mapped);
  for (const bad of [undefined, null, 42, {}, '', 'unknown', 'localhost', '2001:db8::1::2', '[2001:db8::1]', '2001:db8:1:2:3:4:5:6:7',
    '1.2.3.256', '01.2.3.4', ' 192.0.2.45', '192.0.2.45/24', 'fe80::1%', '::ffff:1.2.3.04', '2001:db8::g']) assert.equal(rateLimitKey(bad), 'unknown', String(bad));
  // Any spelling of a random address lands in its own /48, and only there.
  let seed = 7;
  const word = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) % 65536;
  for (let i = 0; i < 200; i++) {
    const words = Array.from({ length: 8 }, () => (i % 3 ? word() : word() % 3));
    const full = words.map((w) => w.toString(16)).join(':');
    const key = rateLimitKey(full);
    const prefix = new BlockList();
    prefix.addSubnet(key.slice(0, -'/48'.length), 48, 'ipv6');
    assert.ok(prefix.check(full, 'ipv6'), full);
    if (key.includes('::')) assert.equal(rateLimitKey(new URL(`http://[${full}]`).hostname.slice(1, -1).toUpperCase()), key, full);
    assert.equal(rateLimitKey([...words.slice(0, 3), word(), word(), word(), word(), word()].map((w) => w.toString(16)).join(':')), key);
    assert.notEqual(rateLimitKey([...words.slice(0, 2), words[2] ^ 1, ...words.slice(3)].map((w) => w.toString(16)).join(':')), key);
  }

  const store = memory();
  const handle = createInbox({ store: () => store, setting: (name) => secrets[name] || '', audit: () => {} });
  // A customer with a routed /48 holds 65,536 /64s. Rotating through them, and through the addresses in each, still gets
  // one budget, so it cannot spread failures over every bucket and keep the owner at 429.
  for (let i = 0; i < AUTH_SLOTS; i++) assert.equal((await handle(request(), { ip: `2001:db8:1:${(i * 3001).toString(16)}::${i + 1}` })).status, 401);
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), { ip: '2001:db8:1:ffff:ffff:ffff:ffff:ffff' })).status, 429, 'another /64 in the same /48');
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), { ip: '2001:db8:2::1' })).status, 200, 'the next /48 has its own budget');
  // A dual-stack server sees IPv4 clients as ::ffff:a.b.c.d. They must not all fall into the ::/48 budget.
  for (let i = 0; i < AUTH_SLOTS; i++) assert.equal((await handle(request(), { ip: '::ffff:198.51.100.7' })).status, 401);
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), { ip: '198.51.100.7' })).status, 429);
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), { ip: '::ffff:198.51.100.8' })).status, 200);
  // Malformed or missing addresses share the fallback budget.
  for (let i = 0; i < AUTH_SLOTS; i++) assert.equal((await handle(request(), { ip: 'not-an-address-' + i })).status, 401);
  for (const context of [{ ip: '2001:db8::1::2' }, { ip: 42 }, {}]) assert.equal((await handle(request(secrets.MAIL_PASSWORD), context)).status, 429);
});

test('only a listed proxy can name the client address', () => {
  const proxies = trustedProxies('127.0.0.1,::1,10.0.0.0/8');
  assert.equal(clientAddress('127.0.0.1', '198.51.100.7', null), '127.0.0.1');
  assert.equal(clientAddress('192.0.2.50', '198.51.100.7', proxies), '192.0.2.50');
  assert.equal(clientAddress('127.0.0.1', '198.51.100.7', proxies), '198.51.100.7');
  assert.equal(clientAddress('::ffff:127.0.0.1', '1.1.1.1, 198.51.100.7, 10.0.0.2', proxies), '198.51.100.7');
  assert.equal(clientAddress('::1', '2001:db8::7', proxies), '2001:db8::7');
  assert.equal(clientAddress('127.0.0.1', undefined, proxies), '127.0.0.1');
  assert.equal(clientAddress('127.0.0.1', 'not-an-address', proxies), 'not-an-address');
  for (const bad of ['', 'localhost', '10.0.0.0/33', '10.0.0.0/8/1', '127.0.0.1,', '::1/129']) assert.throws(() => trustedProxies(bad), /MAIL_TRUSTED_PROXIES/);
  // A /0 range would trust every address, so any client could name its own budget.
  for (const everything of ['0.0.0.0/0', '::/0', '127.0.0.1, ::/00']) assert.throws(() => trustedProxies(everything), /MAIL_TRUSTED_PROXIES must not use a \/0 range/);
});

test('authentication fails closed on missing versions, unconfirmed writes and storage errors', async () => {
  for (const broken of [
    { getWithMetadata: async () => { throw new Error('secret backend details'); } },
    { getWithMetadata: async () => ({ data: { until: 0 } }) },
    { getWithMetadata: async () => null, setJSON: async () => ({ modified: true }) },
  ]) {
    const handle = createInbox({ store: () => broken, setting: (name) => secrets[name] || '', audit: () => {} });
    const response = await handle(request(secrets.MAIL_PASSWORD), ip);
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('Retry-After'), '5');
    assert.doesNotMatch(await response.text(), /secret backend/);
  }
});

test('a delayed release cannot erase a replacement reservation', async () => {
  const store = memory(); const clock = 1_800_000_000_000;
  const first = await reserveAuthentication(store, ip, 'salt', clock);
  await reserveAuthentication(store, ip, 'salt', clock + AUTH_WINDOW_MS);
  const before = structuredClone([...store.data]);
  await first.release();
  assert.deepEqual([...store.data], before);
});

test('previous credentials require an explicit bounded deadline, independent roles and a current credential', async () => {
  const clock = Date.parse('2026-11-03T12:00:00Z');
  const settings = { ...secrets, MAIL_PASSWORD_PREVIOUS: 'old-reader', MAIL_PASSWORD_PREVIOUS_UNTIL: '2026-11-03T13:00:00Z' };
  const check = () => credential('old-reader', 'MAIL_PASSWORD', (name) => settings[name] || '', clock);
  assert.equal(check(), 'previous');
  assert.equal(credential(secrets.MAIL_PASSWORD, 'MAIL_PASSWORD', (name) => settings[name] || '', clock), 'current');
  for (const until of ['', 'invalid', '2026-11-03T12:00:00Z', '2026-11-05T12:00:00Z']) {
    settings.MAIL_PASSWORD_PREVIOUS_UNTIL = until; assert.equal(check(), null);
  }
  settings.MAIL_PASSWORD_PREVIOUS_UNTIL = '2026-11-03T13:00:00Z';
  settings.MAIL_HOOK_SECRET_PREVIOUS = 'old-reader'; assert.equal(check(), null);
  delete settings.MAIL_HOOK_SECRET_PREVIOUS;
  // Nor when it is the other role's current credential: the old reader password became the webhook secret.
  settings.MAIL_HOOK_SECRET = 'old-reader'; assert.equal(check(), null);
  settings.MAIL_HOOK_SECRET = secrets.MAIL_HOOK_SECRET; assert.equal(check(), 'previous');
  settings.MAIL_PASSWORD = ''; assert.equal(check(), null);
});

test('reader and inbound accept previous secrets only during rotation; audit events exclude private data', async () => {
  const store = memory(); const events = []; let clock = Date.parse('2026-11-03T12:00:00Z');
  const settings = { ...secrets, MAIL_PASSWORD_PREVIOUS: 'old-reader', MAIL_HOOK_SECRET_PREVIOUS: 'old-hook',
    MAIL_PASSWORD_PREVIOUS_UNTIL: '2026-11-03T13:00:00Z', MAIL_HOOK_SECRET_PREVIOUS_UNTIL: '2026-11-03T13:00:00Z' };
  const handle = createInbox({ store: () => store, setting: (name) => settings[name] || '', now: () => clock, audit: (event) => events.push(event) });
  assert.equal((await handle(request('old-reader'), ip)).status, 200);
  const inbound = () => new Request('https://example.com/mail/hook/old-hook', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ subject: 'private subject', text: 'private contents', from: 'private@example.org' }) });
  assert.equal((await handle(inbound(), ip)).status, 200);
  assert.equal(events.filter((e) => e.event === 'previous_credential_used').length, 2);
  await handle(request('private-wrong-password'), ip);
  const serialized = JSON.stringify(events);
  for (const value of [...Object.values(settings), ip.ip, 'private subject', 'private contents', 'private@example.org', 'private-wrong-password', '/mail/hook/']) assert.ok(!serialized.includes(value));
  assert.deepEqual(Object.keys(events[0]).sort(), ['at', 'event', 'schema', 'surface']);
  clock = Date.parse('2026-11-03T13:00:00Z');
  assert.equal((await handle(request('old-reader'), ip)).status, 401);
  assert.equal((await handle(inbound(), ip)).status, 404);
});

test('audit sink failures do not interrupt authenticated access', async () => {
  const store = memory(); const handle = createInbox({ store: () => store, setting: (name) => secrets[name] || '', audit: () => { throw Error('logging offline'); } });
  assert.equal((await handle(request(), ip)).status, 401);
  assert.equal((await handle(request(secrets.MAIL_PASSWORD), ip)).status, 200);
});
