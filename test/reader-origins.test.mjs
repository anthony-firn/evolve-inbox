import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { createInbox } from '../src/inbox.mjs';
import { oidcSettings, SESSION_COOKIE } from '../src/oidc.mjs';
import { readerOrigins } from '../src/security.mjs';
import { memoryStore } from './memory-store.mjs';

// Fictional origins only. MAIL_SITE_URL is the inbox's own origin, as for an inbox on its own mail subdomain.
const SITE = 'https://mail.example.test', READER = 'https://www.example.test';
const OIDC = { MAIL_OIDC_ENABLED: 'true', MAIL_OIDC_ISSUER: 'https://idp.example.test', MAIL_OIDC_CLIENT_ID: 'inbox',
  MAIL_OIDC_ROLES: JSON.stringify({ admin: ['inbox-admins'] }) };

function setup(overrides = {}) {
  const settings = { MAIL_PASSWORD: 'test-password', MAIL_HOOK_SECRET: 'test-hook', MAIL_SITE_URL: SITE, MAIL_READER_ORIGINS: READER, ...overrides };
  const store = memoryStore();
  const handle = createInbox({ store: () => store, setting: (k) => settings[k] ?? '', audit: () => {}, now: () => Date.parse('2026-12-01T12:00:00Z') });
  const call = (path, headers = {}, method = 'GET') => handle(new Request(SITE + '/mail/api/' + path, { method, headers }), { ip: '192.0.2.50' });
  return { settings, store, call };
}

test('MAIL_READER_ORIGINS takes exact origins only; anything else turns the list off instead of widening it', () => {
  assert.deepEqual(readerOrigins(''), []);
  assert.deepEqual(readerOrigins('HTTPS://WWW.Example.test/, https://reader.example.test:8443 http://localhost:5173'),
    ['https://www.example.test', 'https://reader.example.test:8443', 'http://localhost:5173']);
  for (const value of ['*', 'https://*.example.test', 'http://www.example.test', 'https://www.example.test/mail', 'https://www.example.test?x=1',
    'https://user@www.example.test', 'www.example.test', 'null', `${READER}, *`]) assert.equal(readerOrigins(value), null, value);
});

test('an inbox on its own subdomain answers its own pages as before and listed readers with CORS', async () => {
  const t = setup({ MAIL_READER_ORIGINS: READER + '/' });
  const auth = { Authorization: 'Bearer test-password' };
  const own = await t.call('messages', { ...auth, Origin: SITE });
  assert.deepEqual([own.status, own.headers.get('access-control-allow-origin')], [200, null]);
  const listed = await t.call('messages', { ...auth, Origin: READER });
  assert.deepEqual([listed.status, listed.headers.get('access-control-allow-origin'), listed.headers.get('vary')], [200, READER, 'Origin']);
  assert.equal(listed.headers.get('access-control-allow-credentials'), null);
  const preflight = await t.call('messages/abcdefghij-1', { Origin: READER, 'Access-Control-Request-Method': 'DELETE' }, 'OPTIONS');
  assert.deepEqual([preflight.status, preflight.headers.get('access-control-allow-methods')], [204, 'GET, POST, DELETE']);
  // Another subdomain of the same site is still another origin.
  const sibling = await t.call('messages', { ...auth, Origin: 'https://shop.example.test' });
  assert.equal(sibling.headers.get('access-control-allow-origin'), null);
});

test('a listed reader signs in with the password only: an identity-provider cookie is never read for it', async () => {
  const t = setup(OIDC);
  const id = 'c'.repeat(43);
  await t.store.setJSON('security/session/' + createHash('sha256').update(id).digest('hex'), { actor: '0123456789abcdef', role: 'admin', name: 'Fictional admin',
    config: oidcSettings((name) => t.settings[name] ?? '').fingerprint, created: Date.parse('2026-12-01T11:00:00Z'), expires: Date.parse('2026-12-01T13:00:00Z') });
  const cookie = { Cookie: `${SESSION_COOKIE}=${id}` };
  assert.equal((await t.call('messages', cookie)).status, 200, 'the cookie works on the inbox page');
  const fromReader = await t.call('messages', { ...cookie, Origin: READER });
  assert.deepEqual([fromReader.status, fromReader.headers.get('access-control-allow-origin')], [401, READER]);
  assert.equal((await t.call('messages', { ...cookie, Origin: READER, Authorization: 'Bearer test-password' })).status, 200);
});

test('discovery says when only identity-provider sign-in is on, which a reader on another origin cannot use', async () => {
  const info = async (settings) => (await (await setup(settings).call('info')).json()).features;
  assert.deepEqual(await info(OIDC), ['cursor', 'sent', 'oidc', 'password']);
  assert.deepEqual(await info({ ...OIDC, MAIL_PASSWORD_LOGIN: 'off' }), ['cursor', 'sent', 'oidc']);
});

test('a malformed MAIL_READER_ORIGINS turns cross-origin readers off and says so', async () => {
  const errors = [];
  const original = console.error;
  console.error = (message) => errors.push(message);
  try {
    const t = setup({ MAIL_READER_ORIGINS: `${READER}, *` });
    const response = await t.call('messages', { Authorization: 'Bearer test-password', Origin: READER });
    assert.equal(response.headers.get('access-control-allow-origin'), null);
  } finally { console.error = original; }
  assert.match(errors.join('\n'), /MAIL_READER_ORIGINS must list exact https origins/);
});
