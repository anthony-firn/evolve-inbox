import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test } from 'node:test';
import { createInbox } from '../src/inbox.mjs';
import { SESSION_COOKIE, TRANSACTION_COOKIE, actorId } from '../src/oidc.mjs';
import { memoryStore } from './memory-store.mjs';
import { createKey, createMockIdp, people, signJwt } from './mock-idp.mjs';

// Everything here is fictional and runs in process: the mock IdP is reached through an injected fetch.
const SITE = 'https://inbox.example.com';
const ROLES = JSON.stringify({ admin: ['inbox-admins'], reader: ['inbox-readers'] });
const MESSAGE = { id: 'mail-fixture-00001', receivedAt: 1, from: 'sender@example.org', to: 'team@example.com', recipients: ['team@example.com'],
  subject: 'Fixture', text: 'Fictional', html: '', attachments: [], auth: {} };
const b64u = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

const cookieHeader = (response, name) => response.headers.getSetCookie().find((value) => value.startsWith(name + '='));
const cookieValue = (response, name) => cookieHeader(response, name)?.slice(name.length + 1).split(';')[0] || undefined;

function setup(overrides = {}, idpOptions = {}, wrapFetch = (fetch) => fetch) {
  const idp = createMockIdp(idpOptions);
  const store = memoryStore([['index', [{ id: MESSAGE.id, subject: MESSAGE.subject, receivedAt: 1 }]], ['msg/' + MESSAGE.id, MESSAGE]]);
  const events = [];
  const settings = { MAIL_PASSWORD: 'fictional-reader-password', MAIL_HOOK_SECRET: 'fictional-hook-secret', MAIL_SITE_URL: SITE,
    MAIL_OIDC_ENABLED: 'true', MAIL_OIDC_ISSUER: idp.issuer, MAIL_OIDC_CLIENT_ID: idp.clientId, MAIL_OIDC_ROLES: ROLES, ...overrides };
  const handle = createInbox({ store: () => store, setting: (name) => settings[name] ?? '', audit: (event) => events.push(event), fetch: wrapFetch(idp.fetch), now: () => Date.now() });
  const call = (path, { method = 'GET', cookies = {}, headers = {} } = {}) => {
    const cookie = Object.entries(cookies).filter(([, value]) => value).map(([name, value]) => `${name}=${value}`).join('; ');
    return handle(new Request(new URL(path, SITE), { method, headers: { ...(cookie ? { cookie } : {}), ...headers } }), { ip: '192.0.2.10' });
  };
  const as = (session, path = '/mail/api/messages', init = {}) => call(path, { ...init, cookies: { [SESSION_COOKIE]: session } });
  // Like a browser: the Strict session cookie reaches /mail/auth/login (same origin) but not the provider's cross-site redirect back.
  async function signIn(user = 'avery', { session, cookies = {}, callback = (url) => url } = {}) {
    const start = await call('/mail/auth/login', { cookies: { [SESSION_COOKIE]: session } });
    const transaction = cookieValue(start, TRANSACTION_COOKIE);
    const authorized = await idp.handle(new Request(start.headers.get('location') + '&user=' + user));
    const target = callback(new URL(authorized.headers.get('location')));
    const back = await call(target.pathname + target.search, { cookies: { [TRANSACTION_COOKIE]: transaction, ...cookies } });
    return { start, back, transaction, target, session: cookieValue(back, SESSION_COOKIE), location: back.headers.get('location') };
  }
  const sessions = () => [...store.data.keys()].filter((key) => key.startsWith('security/session/')).length;
  const last = () => events.at(-1);
  return { idp, store, events, settings, call, as, signIn, sessions, last };
}

test('with OIDC off (the default) there are no sign-in routes, session cookies are ignored and the password works as before', async () => {
  const { call } = setup({ MAIL_OIDC_ENABLED: '' });
  for (const [path, method] of [['/mail/auth/login', 'GET'], ['/mail/auth/callback?code=x&state=y', 'GET'], ['/mail/auth/logout', 'POST']]) {
    assert.equal((await call(path, { method })).status, 404);
  }
  assert.equal((await call('/mail/api/messages', { cookies: { [SESSION_COOKIE]: 'a'.repeat(43) } })).status, 401);
  const password = { Authorization: 'Bearer fictional-reader-password' };
  assert.equal((await call('/mail/api/messages', { headers: password })).status, 200);
  assert.deepEqual(await (await call('/mail/api/session', { headers: password })).json(), { method: 'password', role: 'admin' });
  assert.match(await (await call('/mail')).text(), /const signIn = \{"oidc":false,"password":true\};/);
});

test('sign-in uses PKCE, state and nonce, then sets a host-only strict session that the API accepts', async () => {
  const { idp, call, as, signIn, store, events } = setup();
  assert.match(await (await call('/mail')).text(), /const signIn = \{"oidc":true,"password":true\};/);
  const { start, back, session, location } = await signIn('avery');
  assert.equal(start.status, 302);
  const authorize = new URL(start.headers.get('location'));
  assert.equal(authorize.origin + authorize.pathname, idp.issuer + '/authorize');
  const q = authorize.searchParams;
  const [state, nonce, verifier] = cookieValue(start, TRANSACTION_COOKIE).split('.');
  assert.deepEqual({ type: q.get('response_type'), client: q.get('client_id'), redirect: q.get('redirect_uri'), method: q.get('code_challenge_method'), state: q.get('state'), nonce: q.get('nonce') },
    { type: 'code', client: idp.clientId, redirect: SITE + '/mail/auth/callback', method: 'S256', state, nonce });
  assert.deepEqual(q.get('scope').split(' ').sort(), ['email', 'openid', 'profile']);
  assert.equal(q.get('code_challenge'), createHash('sha256').update(verifier).digest('base64url'));
  assert.ok(!authorize.href.includes(verifier), 'the PKCE verifier never goes to the browser address bar');
  assert.match(cookieHeader(start, TRANSACTION_COOKIE), /^__Host-inbox-oidc=[\w-]{43}\.[\w-]{43}\.[\w-]{43}; Path=\/; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);

  assert.equal(back.status, 303);
  assert.equal(location, '/mail/');
  assert.match(cookieHeader(back, SESSION_COOKIE), /^__Host-inbox-session=[\w-]{43}; Path=\/; Max-Age=28800; HttpOnly; Secure; SameSite=Strict$/);
  assert.match(cookieHeader(back, TRANSACTION_COOKIE), /^__Host-inbox-oidc=; Path=\/; Max-Age=0;/);
  assert.equal(back.headers.get('Cache-Control'), 'no-store');

  const me = await (await as(session, '/mail/api/session')).json();
  assert.equal(me.method, 'oidc');
  assert.equal(me.role, 'admin');
  assert.equal(me.actor, actorId(idp.issuer, people.avery.sub));
  assert.equal(me.name, people.avery.name);
  assert.ok(me.expiresAt > Date.now());
  assert.equal((await as(session)).status, 200);
  assert.ok(![...store.data.keys()].some((key) => key.includes(session)), 'storage holds a hash of the session ID, not the cookie');
  assert.deepEqual(events, [{ schema: 'evolve-inbox.audit.v1', at: events[0].at, event: 'signin_succeeded', surface: 'reader', actor: me.actor, role: 'admin' }]);
});

test('group claims map to least-privilege roles; people in no mapped group get no session', async () => {
  const { as, signIn, last, sessions, store } = setup();
  const reader = (await signIn('riley')).session;
  const actor = actorId(createMockIdp().issuer, people.riley.sub);
  assert.equal((await as(reader)).status, 200);
  assert.equal((await as(reader, '/mail/api/messages/' + MESSAGE.id)).status, 200);
  assert.equal((await as(reader, '/mail/api/status')).status, 403);
  assert.deepEqual([last().event, last().reason, last().actor], ['access_denied', 'role', actor]);
  assert.equal((await as(reader, '/mail/api/messages/' + MESSAGE.id, { method: 'DELETE', headers: { Origin: SITE } })).status, 403);
  assert.ok(store.data.has('msg/' + MESSAGE.id));

  const outsider = await signIn('casey');
  assert.equal(outsider.location, '/mail/?signin=denied');
  assert.equal(outsider.session, undefined);
  assert.deepEqual([last().event, last().reason, last().actor], ['signin_denied', 'no_role', actorId(createMockIdp().issuer, people.casey.sub)]);
  assert.equal(sessions(), 1);

  const admin = (await signIn('avery')).session;
  assert.equal((await as(admin, '/mail/api/status')).status, 200);
  assert.equal((await as(admin, '/mail/api/messages/' + MESSAGE.id, { method: 'DELETE', headers: { Origin: SITE } })).status, 200);
  assert.deepEqual([last().event, last().actor], ['message_deleted', actorId(createMockIdp().issuer, people.avery.sub)]);
});

test('the role claim is configurable and may be a single string', async () => {
  const { idp, as, signIn } = setup({ MAIL_OIDC_ROLE_CLAIM: 'roles' });
  idp.tamper = ({ groups, ...claims }) => signJwt({ ...claims, roles: 'inbox-readers' }, idp.key);
  const { session } = await signIn('avery');
  assert.equal((await (await as(session, '/mail/api/session')).json()).role, 'reader');
});

test('mapping roles by email requires a verified email and ignores case', async () => {
  const { idp, signIn, as, last } = setup({ MAIL_OIDC_ROLE_CLAIM: 'email', MAIL_OIDC_ROLES: JSON.stringify({ reader: ['Riley@Example.com'] }) });
  assert.equal((await (await as((await signIn('riley')).session, '/mail/api/session')).json()).role, 'reader');
  idp.tamper = (claims) => signJwt({ ...claims, email_verified: false }, idp.key);
  const unverified = await signIn('riley');
  assert.equal(unverified.session, undefined);
  assert.equal(unverified.location, '/mail/?signin=denied');
  assert.equal(last().reason, 'email_unverified');
});

test('ID tokens that fail validation never create a session, and the log says which check refused them', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  const impostor = createKey('mock-key-1'); // Same key ID as the provider's, different key.
  const now = () => Math.floor(Date.now() / 1000);
  const cases = {
    'a signature from another key': (c) => signJwt(c, impostor),
    'another audience': (c, idp) => signJwt({ ...c, aud: 'another-client' }, idp.key),
    'an extra audience without azp': (c, idp) => signJwt({ ...c, aud: [c.aud, 'another-client'] }, idp.key),
    'another issuer': (c, idp) => signJwt({ ...c, iss: 'https://impostor.example.test' }, idp.key),
    'expiry beyond the clock tolerance': (c, idp) => signJwt({ ...c, iat: now() - 600, exp: now() - 61 }, idp.key),
    'not valid until beyond the clock tolerance': (c, idp) => signJwt({ ...c, nbf: now() + 120 }, idp.key),
    'another nonce': (c, idp) => signJwt({ ...c, nonce: 'n'.repeat(43) }, idp.key),
    'no nonce': ({ nonce, ...c }, idp) => signJwt(c, idp.key),
    'no subject': ({ sub, ...c }, idp) => signJwt(c, idp.key),
    'alg none': (c) => `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u(c)}.`,
    'HS256 keyed with the client ID': (c, idp) => {
      const input = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(c)}`;
      return `${input}.${createHmac('sha256', idp.clientId).update(input).digest('base64url')}`;
    },
  };
  const hs256 = (c, idp) => {
    const input = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(c)}`;
    return `${input}.${createHmac('sha256', idp.clientId).update(input).digest('base64url')}`;
  };
  const expected = {
    'a signature from another key': 'OAUTH_INVALID_RESPONSE',
    'another audience': 'OAUTH_JWT_CLAIM_COMPARISON_FAILED/aud',
    'an extra audience without azp': 'OAUTH_JWT_CLAIM_COMPARISON_FAILED/aud',
    'another issuer': 'OAUTH_JWT_CLAIM_COMPARISON_FAILED/iss',
    'expiry beyond the clock tolerance': 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED/exp',
    'not valid until beyond the clock tolerance': 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED/nbf',
    'another nonce': 'OAUTH_JWT_CLAIM_COMPARISON_FAILED/nonce',
    'no nonce': 'OAUTH_INVALID_RESPONSE',
    'no subject': 'OAUTH_INVALID_RESPONSE',
    'alg none': 'OAUTH_INVALID_RESPONSE',
    'HS256 keyed with the client ID': 'OAUTH_INVALID_RESPONSE',
    HS256: 'OAUTH_INVALID_RESPONSE',
  };
  for (const [name, tamper] of Object.entries(cases)) {
    const { idp, signIn, sessions, last } = setup();
    idp.tamper = tamper;
    logged.mock.resetCalls();
    const { back, session, location } = await signIn('avery');
    assert.equal(back.status, 303, name);
    assert.equal(location, '/mail/?signin=failed', name);
    assert.equal(session, undefined, name);
    assert.equal(sessions(), 0, name);
    assert.deepEqual([last().event, last().reason], ['signin_denied', 'id_token_invalid'], name);
    assert.deepEqual(logged.mock.calls.map((c) => c.arguments[0]), [`OIDC sign-in refused (id_token_invalid): ${expected[name]}`], name);
  }

  // A provider whose metadata advertises HS256 and none must still be refused: the inbox's own algorithm list decides.
  for (const [name, tamper] of [['alg none', cases['alg none']], ['HS256', hs256]]) {
    const { idp, signIn, sessions } = setup();
    idp.metadata = { id_token_signing_alg_values_supported: ['HS256', 'none', 'ES256'] };
    idp.tamper = tamper;
    logged.mock.resetCalls();
    const { session } = await signIn('avery');
    assert.equal(session, undefined, name);
    assert.equal(sessions(), 0, name);
    assert.deepEqual(logged.mock.calls.map((c) => c.arguments[0]), [`OIDC sign-in refused (id_token_invalid): ${expected[name]}`], name);
  }
  const { idp, signIn } = setup();
  idp.tamper = (c) => signJwt({ ...c, exp: now() - 30 }, idp.key);
  assert.ok((await signIn('avery')).session, 'a clock difference within 60 seconds is tolerated');
});

test('callback tampering, mix-up, code replay and a wrong PKCE verifier are refused', async () => {
  const check = async (expected, run) => {
    const context = setup();
    const result = await run(context);
    assert.equal(result.session, undefined, expected);
    assert.equal(context.sessions(), 0, expected);
    assert.deepEqual([context.last().event, context.last().reason], ['signin_denied', expected]);
    assert.match(cookieHeader(result.back, TRANSACTION_COOKIE), /Max-Age=0/, 'the transaction ends whatever the outcome');
  };
  await check('callback_invalid', ({ signIn }) => signIn('avery', { callback: (url) => { url.searchParams.set('state', 's'.repeat(43)); return url; } }));
  await check('callback_invalid', ({ signIn }) => signIn('avery', { callback: (url) => { url.searchParams.set('iss', 'https://impostor.example.test'); return url; } }));
  await check('callback_invalid', ({ signIn }) => signIn('avery', { callback: (url) => { url.searchParams.delete('iss'); return url; } }));
  await check('callback_invalid', ({ signIn }) => signIn('avery', { callback: (url) => { url.searchParams.append('state', 's'.repeat(43)); return url; } }));
  await check('idp_error', ({ signIn }) => signIn('deny'));
  await check('no_transaction', ({ signIn }) => signIn('avery', { cookies: { [TRANSACTION_COOKIE]: '' } }));

  // Replay: someone holding both the callback URL and the transaction cookie cannot reuse a spent code.
  const replay = setup();
  const first = await replay.signIn('avery');
  assert.ok(first.session);
  const again = await replay.call(first.target.pathname + first.target.search, { cookies: { [TRANSACTION_COOKIE]: first.transaction } });
  assert.equal(cookieValue(again, SESSION_COOKIE), undefined);
  assert.deepEqual([replay.last().event, replay.last().reason], ['signin_denied', 'token_rejected']);

  // PKCE: a matching state with another verifier (an injected code) fails at the token endpoint.
  const pkce = setup();
  const start = await pkce.call('/mail/auth/login');
  const [state, nonce] = cookieValue(start, TRANSACTION_COOKIE).split('.');
  const authorized = await pkce.idp.handle(new Request(start.headers.get('location') + '&user=avery'));
  const target = new URL(authorized.headers.get('location'));
  const injected = await pkce.call(target.pathname + target.search, { cookies: { [TRANSACTION_COOKIE]: [state, nonce, 'v'.repeat(43)].join('.') } });
  assert.equal(cookieValue(injected, SESSION_COOKIE), undefined);
  assert.deepEqual([pkce.last().event, pkce.last().reason], ['signin_denied', 'token_rejected']);
});

test('sign-in never redirects anywhere but the inbox', async () => {
  const { call, signIn } = setup();
  const start = await call('/mail/auth/login?next=https://elsewhere.example&redirect_uri=https://elsewhere.example/cb');
  assert.equal(new URL(start.headers.get('location')).searchParams.get('redirect_uri'), SITE + '/mail/auth/callback');
  const forged = await call('/mail/auth/login', { headers: { Host: 'elsewhere.example', 'X-Forwarded-Host': 'elsewhere.example' } });
  assert.equal(new URL(forged.headers.get('location')).searchParams.get('redirect_uri'), SITE + '/mail/auth/callback');
  const { location } = await signIn('avery', { callback: (url) => { url.searchParams.set('next', 'https://elsewhere.example'); return url; } });
  assert.equal(location, '/mail/');
});

test('starting a new sign-in ends the session the browser holds; each sign-in gets a new ID; sign-out deletes it', async () => {
  const { as, call, signIn, sessions, last } = setup();
  const first = (await signIn('avery')).session;
  const { start, session: second } = await signIn('avery', { session: first });
  assert.match(cookieHeader(start, SESSION_COOKIE), /^__Host-inbox-session=; Path=\/; Max-Age=0;/);
  assert.notEqual(second, first);
  assert.equal(sessions(), 1);
  assert.equal((await as(first)).status, 401);
  assert.deepEqual([last().event, last().reason], ['auth_rejected', 'session']);

  const logout = (headers) => call('/mail/auth/logout', { method: 'POST', cookies: { [SESSION_COOKIE]: second }, headers });
  assert.equal((await logout({})).status, 403, 'sign-out needs the inbox origin');
  assert.equal((await logout({ Origin: 'https://elsewhere.example' })).status, 403);
  assert.equal((await logout({ Origin: SITE, 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await as(second)).status, 200);
  assert.equal((await call('/mail/auth/logout', { cookies: { [SESSION_COOKIE]: second } })).status, 404, 'GET cannot sign out');
  const out = await logout({ Origin: SITE, 'Sec-Fetch-Site': 'same-origin' });
  assert.equal(out.status, 200);
  assert.match(cookieHeader(out, SESSION_COOKIE), /^__Host-inbox-session=; Path=\/; Max-Age=0; HttpOnly; Secure; SameSite=Strict$/);
  assert.equal(last().event, 'signout');
  assert.equal(sessions(), 0);
  assert.equal((await as(second)).status, 401);
});

test('sessions end at their absolute lifetime', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-05T12:00:00Z') });
  const { as, signIn, sessions } = setup({ MAIL_OIDC_SESSION_HOURS: '2' });
  const { session, back } = await signIn('riley');
  assert.match(cookieHeader(back, SESSION_COOKIE), /Max-Age=7200;/);
  t.mock.timers.tick(2 * 3_600_000 - 1000);
  assert.equal((await as(session)).status, 200);
  t.mock.timers.tick(1000);
  assert.equal((await as(session)).status, 401);
  assert.equal(sessions(), 0, 'an expired session is deleted when next presented');
});

test('changing the issuer, client, role claim, role mapping or session epoch ends every session', async () => {
  const changes = { MAIL_OIDC_ROLES: JSON.stringify({ admin: ['inbox-owners'], reader: ['inbox-readers'] }), MAIL_OIDC_ROLE_CLAIM: 'roles',
    MAIL_OIDC_CLIENT_ID: 'another-client', MAIL_OIDC_ISSUER: 'https://other-idp.example.test', MAIL_OIDC_SESSION_EPOCH: '2026-12-05' };
  for (const [name, value] of Object.entries(changes)) {
    const { as, signIn, settings, sessions } = setup();
    const { session } = await signIn('avery');
    settings[name] = value;
    assert.equal((await as(session)).status, 401, name);
    assert.equal(sessions(), 0, name);
  }
  const { as, signIn, settings } = setup();
  const { session } = await signIn('riley');
  settings.MAIL_OIDC_ENABLED = '';
  assert.equal((await as(session)).status, 401, 'sessions are unusable while OIDC is off');
  settings.MAIL_OIDC_ENABLED = 'true';
  settings.MAIL_OIDC_SESSION_EPOCH = 'after-incident';
  assert.equal((await as(session)).status, 401, 'a new epoch keeps them ended when OIDC returns');
});

test('expired session records are cleared at the next sign-in', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-05T12:00:00Z') });
  const { signIn, sessions } = setup({ MAIL_OIDC_SESSION_HOURS: '1' });
  await signIn('riley');
  await signIn('avery');
  assert.equal(sessions(), 2);
  t.mock.timers.tick(3_600_000);
  await signIn('avery');
  assert.equal(sessions(), 1, 'only the new session remains');
});

test('cookie-authenticated requests must come from the inbox origin; Authorization headers take the password path', async () => {
  const { as, signIn, last, store } = setup();
  const session = (await signIn('avery')).session;
  const remove = (headers) => as(session, '/mail/api/messages/' + MESSAGE.id, { method: 'DELETE', headers });
  assert.equal((await remove({})).status, 403);
  assert.equal((await remove({ Origin: 'https://elsewhere.example' })).status, 403);
  assert.deepEqual([last().event, last().reason], ['access_denied', 'origin']);
  assert.equal((await as(session, '/mail/api/messages', { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await as(session, '/mail/api/messages', { headers: { 'Sec-Fetch-Site': 'same-origin' } })).status, 200);
  assert.ok(store.data.has('msg/' + MESSAGE.id));
  assert.equal((await as(session, '/mail/api/messages', { headers: { Authorization: 'Bearer wrong' } })).status, 401);
});

test('MAIL_PASSWORD_LOGIN=off refuses the shared password while IdP sign-in keeps working', async (t) => {
  const on = setup();
  assert.equal((await on.call('/mail/api/messages', { headers: { Authorization: 'Bearer fictional-reader-password' } })).status, 200);
  const off = setup({ MAIL_PASSWORD_LOGIN: 'off' });
  assert.equal((await off.call('/mail/api/messages', { headers: { Authorization: 'Bearer fictional-reader-password' } })).status, 401);
  const logged = t.mock.method(console, 'error', () => {});
  for (const [value, status] of [[' On ', 200], ['OFF', 401], [' off ', 401], ['false', 401], ['0', 401]]) {
    const { call } = setup({ MAIL_PASSWORD_LOGIN: value });
    assert.equal((await call('/mail/api/messages', { headers: { Authorization: 'Bearer fictional-reader-password' } })).status, status, value);
  }
  assert.ok(logged.mock.calls.some((c) => c.arguments[0].startsWith('MAIL_PASSWORD_LOGIN must be on or off')), 'unclear values fail closed and are logged');
  assert.match(await (await off.call('/mail')).text(), /const signIn = \{"oidc":true,"password":false\};/);
  assert.equal((await off.as((await off.signIn('riley')).session)).status, 200);
});

test('a rotated signing key is fetched once the cached key set is a minute old; unpublished keys are never trusted', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-05T12:00:00Z') });
  const { idp, signIn, last } = setup();
  assert.ok((await signIn('avery')).session);
  const next = createKey('mock-key-2');
  idp.published = [idp.key.jwk, next.jwk];
  idp.tamper = (claims) => signJwt(claims, next);
  assert.equal((await signIn('avery')).session, undefined, 'unknown key IDs do not refetch more than once a minute');
  assert.equal(last().reason, 'id_token_invalid');
  t.mock.timers.tick(61_000);
  idp.tamper = (claims) => signJwt(claims, next);
  assert.ok((await signIn('avery')).session, 'the rotated key is picked up');
  t.mock.timers.tick(61_000);
  const foreign = createKey('mock-key-3');
  idp.tamper = (claims) => signJwt(claims, foreign);
  assert.equal((await signIn('avery')).session, undefined);
  assert.equal(last().reason, 'id_token_invalid');
});

test('confidential clients authenticate with client_secret_basic', async () => {
  const good = setup({ MAIL_OIDC_CLIENT_SECRET: 'fictional-client-secret' }, { clientSecret: 'fictional-client-secret' });
  assert.ok((await good.signIn('avery')).session);
  const bad = setup({ MAIL_OIDC_CLIENT_SECRET: 'another-secret' }, { clientSecret: 'fictional-client-secret' });
  assert.equal((await bad.signIn('avery')).session, undefined);
  assert.equal(bad.last().reason, 'token_rejected');
});

test('misconfiguration and provider outages fail closed without contacting the provider or blocking the password', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  for (const [name, value] of [['MAIL_OIDC_ROLES', 'not json'], ['MAIL_OIDC_ROLES', '{"owner":["x"]}'], ['MAIL_OIDC_ROLES', '{"admin":[]}'],
    ['MAIL_OIDC_ISSUER', 'http://idp.example.test'], ['MAIL_SITE_URL', ''], ['MAIL_OIDC_CLIENT_ID', ''], ['MAIL_OIDC_SESSION_HOURS', '48']]) {
    const { idp, call, last } = setup({ [name]: value });
    const start = await call('/mail/auth/login');
    assert.equal(start.headers.get('location'), '/mail/?signin=failed', name);
    assert.deepEqual([last().event, last().reason], ['signin_denied', 'not_configured'], name);
    assert.deepEqual(idp.requests, [], name);
    assert.equal((await call('/mail/api/messages', { headers: { Authorization: 'Bearer fictional-reader-password' } })).status, 200);
  }
  assert.ok(logged.mock.calls.every((c) => /^OIDC sign-in is off until MAIL_[A-Z_]+ is valid\.$/.test(c.arguments[0])));
  assert.ok(!JSON.stringify(logged.mock.calls).includes('not json'), 'setting values are never logged');

  const mismatch = setup();
  mismatch.idp.metadata = { issuer: 'https://impostor.example.test' };
  assert.equal((await mismatch.call('/mail/auth/login')).headers.get('location'), '/mail/?signin=failed');
  assert.equal(mismatch.last().reason, 'not_configured');

  const down = setup();
  down.idp.handle = async () => { throw new TypeError('fetch failed'); };
  assert.equal((await down.call('/mail/auth/login')).headers.get('location'), '/mail/?signin=failed');
  assert.equal(down.last().reason, 'idp_unavailable');
});

test('identity audit events stay pseudonymous', async () => {
  const { idp, signIn, call, as, events } = setup({ MAIL_OIDC_CLIENT_SECRET: 'fictional-client-secret' }, { clientSecret: 'fictional-client-secret' });
  const { session, transaction } = await signIn('avery');
  await signIn('casey');
  await as(session, '/mail/api/messages/' + MESSAGE.id, { method: 'DELETE', headers: { Origin: SITE } });
  await call('/mail/auth/logout', { method: 'POST', cookies: { [SESSION_COOKIE]: session }, headers: { Origin: SITE } });
  assert.deepEqual(events.map((e) => e.event), ['signin_succeeded', 'signin_denied', 'message_deleted', 'signout']);
  const serialized = JSON.stringify(events);
  for (const person of Object.values(people)) for (const value of [person.sub, person.email, person.name]) assert.ok(!serialized.includes(value), value);
  for (const value of [session, transaction, idp.issuer, 'fictional-client-secret', MESSAGE.id]) assert.ok(!serialized.includes(value));
  for (const event of events) assert.ok(Object.keys(event).every((key) => ['schema', 'at', 'event', 'surface', 'actor', 'role', 'reason'].includes(key)));
});

test('paths that only look like API routes are 404 and leave no audit event', async () => {
  const { signIn, as, call, events } = setup();
  const admin = (await signIn('avery')).session;
  const before = events.length;
  for (const path of ['/mail/api/message', '/mail/api/message/', '/mail/api/messages/', '/mail/api/Status', '/mail/api/']) {
    assert.equal((await as(admin, path)).status, 404, path);
    assert.equal((await as(admin, path, { method: 'DELETE', headers: { Origin: SITE } })).status, 404, 'DELETE ' + path);
  }
  const password = { Authorization: 'Bearer fictional-reader-password' };
  assert.equal((await call('/mail/api/message', { headers: password })).status, 404);
  assert.equal(events.length, before, 'no storage alarm or other event');
});

test('lowering MAIL_OIDC_SESSION_HOURS shortens sessions that are already signed in', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-05T12:00:00Z') });
  const { settings, as, signIn, sessions } = setup({ MAIL_OIDC_SESSION_HOURS: '8' });
  const { session } = await signIn('riley');
  settings.MAIL_OIDC_SESSION_HOURS = '2';
  t.mock.timers.tick(2 * 3_600_000 - 1000);
  assert.equal((await as(session)).status, 200);
  t.mock.timers.tick(1000);
  assert.equal((await as(session)).status, 401);
  assert.equal(sessions(), 0);
});

test('MAIL_OIDC_ROLE_CLAIM accepts groups, roles, email and sub only; any other claim is invalid configuration', async (t) => {
  t.mock.method(console, 'error', () => {});
  for (const claim of ['name', 'preferred_username', 'upn', 'nickname', 'admin', 'Groups', ' groups']) {
    const { idp, call, last } = setup({ MAIL_OIDC_ROLE_CLAIM: claim });
    const start = await call('/mail/auth/login');
    assert.equal(start.headers.get('location'), '/mail/?signin=failed', claim);
    assert.deepEqual([last().event, last().reason], ['signin_denied', 'not_configured'], claim);
    assert.deepEqual(idp.requests, [], claim);
    assert.equal((await call('/mail/api/messages', { cookies: { [SESSION_COOKIE]: 'a'.repeat(43) } })).status, 401);
  }
  const { idp, as, signIn } = setup({ MAIL_OIDC_ROLE_CLAIM: 'sub', MAIL_OIDC_ROLES: JSON.stringify({ reader: [people.riley.sub] }) });
  assert.equal((await (await as((await signIn('riley')).session, '/mail/api/session')).json()).role, 'reader');
  assert.equal((await signIn('casey')).session, undefined);
  assert.ok(idp.requests.length > 0);
});

test('sign-out deletes the server record even while the configuration is invalid, and still checks the origin', async (t) => {
  t.mock.method(console, 'error', () => {});
  const { settings, call, as, signIn, sessions } = setup();
  const { session } = await signIn('avery');
  settings.MAIL_OIDC_ROLES = 'not json';
  const logout = (headers) => call('/mail/auth/logout', { method: 'POST', cookies: { [SESSION_COOKIE]: session }, headers });
  assert.equal((await logout({})).status, 403, 'no origin');
  assert.equal((await logout({ Origin: 'https://elsewhere.example' })).status, 403);
  assert.equal(sessions(), 1, 'a refused request deletes nothing');
  const out = await logout({ Origin: SITE });
  assert.equal(out.status, 200);
  assert.match(cookieHeader(out, SESSION_COOKIE), /Max-Age=0/);
  assert.equal(sessions(), 0);
  settings.MAIL_OIDC_ROLES = ROLES;
  assert.equal((await as(session)).status, 401, 'fixing the configuration does not bring the session back');
});

test('only the inbox\'s own navigations end the session at sign-in; a link or image from another site does not', async () => {
  const { call, as, signIn, sessions } = setup();
  for (const [site, ended] of [['cross-site', false], ['same-site', false], ['same-origin', true], ['none', true], [null, true]]) {
    const { session } = await signIn('avery');
    const login = await call('/mail/auth/login', { cookies: { [SESSION_COOKIE]: session }, headers: site ? { 'Sec-Fetch-Site': site } : {} });
    assert.equal(login.status, 302, String(site));
    assert.equal((await as(session)).status, ended ? 401 : 200, String(site));
    assert.equal(sessions(), ended ? 0 : 1, String(site));
    if (!ended) await call('/mail/auth/logout', { method: 'POST', cookies: { [SESSION_COOKIE]: session }, headers: { Origin: SITE } });
  }
});

test('one deadline covers the token and key-set fetches of a sign-in, and oversized provider responses are refused', async () => {
  const signals = [];
  const watched = setup({}, {}, (fetch) => (url, init) => { signals.push([new URL(url).pathname, init?.signal]); return fetch(url, init); });
  assert.ok((await watched.signIn('avery')).session);
  const token = signals.find(([path]) => path === '/token'), jwks = signals.find(([path]) => path === '/jwks');
  assert.ok(token[1] instanceof AbortSignal && token[1] === jwks[1], 'token and JWKS requests share one signal');

  const oversized = (path, make) => setup({}, {}, (fetch) => async (url, init) => {
    const response = await fetch(url, init);
    return new URL(url).pathname === path ? make(response) : response;
  });
  const big = oversized('/jwks', (response) => new Response(new Uint8Array(300 * 1024).fill(32), { headers: response.headers }));
  assert.equal((await big.signIn('avery')).session, undefined);
  assert.equal(big.sessions(), 0);
  assert.equal(big.last().reason, 'idp_unavailable');

  const declared = oversized('/token', (response) => new Response(response.body, { headers: { ...Object.fromEntries(response.headers), 'content-length': String(2 ** 20) } }));
  assert.equal((await declared.signIn('avery')).session, undefined);
  assert.equal(declared.last().reason, 'idp_unavailable');
});
