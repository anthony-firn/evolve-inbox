// Optional sign-in through an OpenID Connect identity provider. Design and threat model: docs/auth-oidc.md.
// Protocol checks (discovery, PKCE, state, iss, ID token claims and JWS signatures) come from oauth4webapi;
// this module adds configuration, cookies, server-side sessions, role mapping and audit events.
import { createHash, randomBytes } from 'node:crypto';
import * as oauth from 'oauth4webapi';
import { json, noStore } from './security.mjs';
import { writeJSON } from './mail-store.mjs';

export const SESSION_COOKIE = '__Host-inbox-session';
export const TRANSACTION_COOKIE = '__Host-inbox-oidc';
// Asymmetric only: never "none" or HMAC, whatever the provider's metadata lists.
const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'Ed25519', 'EdDSA'];
const CLOCK_TOLERANCE_SECONDS = 60;
const DISCOVERY_TTL_MS = 3_600_000;
const TRANSACTION_SECONDS = 600;
// A name in the ID token that is user-editable or unverified at many providers (the nOAuth class) must never decide a role.
const ROLE_CLAIMS = ['groups', 'roles', 'email', 'sub'];
const FETCH_DEADLINE_MS = 8_000;
const MAX_RESPONSE_BYTES = 256 * 1024;
// Closed values for the log: the library's error code and the name of the claim that failed, never a claim value.
const LOGGED_CLAIMS = new Set(['iss', 'aud', 'azp', 'sub', 'exp', 'iat', 'nbf', 'nonce', 'alg', 'typ', 'kid']);
const RANDOM = /^[A-Za-z0-9_-]{43}$/;

const on = (value) => value.trim().toLowerCase() === 'true';
const loopback = (url) => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
function origin(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  const secure = url.protocol === 'https:' || (url.protocol === 'http:' && loopback(url));
  return secure && !url.username && !url.password && !url.search && !url.hash ? url : null;
}

/** null when off; { invalid: SETTING_NAME } when misconfigured. Setting values are never echoed. */
export function oidcSettings(setting) {
  if (!on(setting('MAIL_OIDC_ENABLED'))) return null;
  const site = origin(setting('MAIL_SITE_URL'));
  if (!site || site.pathname !== '/') return { invalid: 'MAIL_SITE_URL' };
  const issuer = origin(setting('MAIL_OIDC_ISSUER'));
  if (!issuer) return { invalid: 'MAIL_OIDC_ISSUER' };
  const clientId = setting('MAIL_OIDC_CLIENT_ID');
  if (!clientId) return { invalid: 'MAIL_OIDC_CLIENT_ID' };
  let roles;
  try { roles = JSON.parse(setting('MAIL_OIDC_ROLES')); } catch { return { invalid: 'MAIL_OIDC_ROLES' }; }
  const values = (list) => list === undefined ? [] : Array.isArray(list) && list.every((v) => typeof v === 'string' && v) ? list : null;
  const admin = values(roles?.admin), reader = values(roles?.reader);
  if (!roles || typeof roles !== 'object' || Array.isArray(roles) || Object.keys(roles).some((k) => k !== 'admin' && k !== 'reader') ||
      !admin || !reader || !admin.length && !reader.length) return { invalid: 'MAIL_OIDC_ROLES' };
  const hours = Number(setting('MAIL_OIDC_SESSION_HOURS') || 8);
  if (!Number.isInteger(hours) || hours < 1 || hours > 24) return { invalid: 'MAIL_OIDC_SESSION_HOURS' };
  const claim = setting('MAIL_OIDC_ROLE_CLAIM') || 'groups';
  if (!ROLE_CLAIMS.includes(claim)) return { invalid: 'MAIL_OIDC_ROLE_CLAIM' };
  const scope = new Set(['openid', ...(setting('MAIL_OIDC_SCOPES') || 'openid email profile').split(/\s+/).filter(Boolean)]);
  // Sessions only stay valid under the configuration that granted them. Changing any of these, or the epoch, ends them all.
  const fingerprint = createHash('sha256').update(JSON.stringify([issuer.href, clientId, claim, admin, reader, setting('MAIL_OIDC_SESSION_EPOCH')])).digest('hex').slice(0, 16);
  return { site: site.origin, issuer, clientId, clientSecret: setting('MAIL_OIDC_CLIENT_SECRET'), scope: [...scope].join(' '),
    claim, admin, reader, fingerprint, sessionMs: hours * 3_600_000, redirectUri: site.origin + '/mail/auth/callback' };
}

export function readCookie(req, name) {
  for (const part of (req.headers.get('cookie') ?? '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return '';
}
const cookie = (name, value, seconds, sameSite) => `${name}=${value}; Path=/; Max-Age=${seconds}; HttpOnly; Secure; SameSite=${sameSite}`;
const sessionKey = (id) => 'security/session/' + createHash('sha256').update(id).digest('hex');
export const actorId = (issuer, subject) => createHash('sha256').update(issuer + '\n' + subject).digest('hex').slice(0, 16);
const refusal = (error) => {
  const code = /^OAUTH_[A-Z_]{3,40}$/.test(error?.code) ? error.code : 'other';
  return LOGGED_CLAIMS.has(error?.cause?.claim) ? `${code}/${error.cause.claim}` : code;
};
const unreachable = (error) => error?.name === 'TimeoutError' || error?.name === 'AbortError' || (error instanceof TypeError && !error.code);

/** Admin wins over reader. Email is only trusted when the provider says it is verified. */
export function roleFor(config, claims) {
  const email = config.claim === 'email';
  if (email && claims.email_verified !== true) return { denied: 'email_unverified' };
  const raw = claims[config.claim];
  const held = (typeof raw === 'string' ? [raw] : Array.isArray(raw) ? raw.filter((v) => typeof v === 'string') : [])
    .map((v) => email ? v.toLowerCase() : v);
  const match = (list) => list.some((v) => held.includes(email ? v.toLowerCase() : v));
  return match(config.admin) ? { role: 'admin' } : match(config.reader) ? { role: 'reader' } : { denied: 'no_role' };
}

export function createOidc({ setting, store, fetch: request = globalThis.fetch, now = Date.now, log = (message) => console.error(message) }) {
  let discovered = null;
  const enabled = () => on(setting('MAIL_OIDC_ENABLED'));
  const settings = () => {
    const config = oidcSettings(setting);
    if (config?.invalid) log(`OIDC sign-in is off until ${config.invalid} is valid.`);
    return config;
  };
  // One deadline per sign-in step, shared by every fetch in it, and a cap on how much of each response is read.
  const limited = async (url, init) => {
    const response = await request(url, init);
    if (!response.body) return response;
    if (Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES) { await response.body.cancel().catch(() => {}); throw new TypeError('Response too large'); }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) throw new TypeError('Response too large');
      chunks.push(chunk);
    }
    return new Response(Buffer.concat(chunks), { status: response.status, statusText: response.statusText, headers: response.headers });
  };
  const io = (config, signal = AbortSignal.timeout(FETCH_DEADLINE_MS)) => ({ [oauth.customFetch]: limited, [oauth.allowInsecureRequests]: config.issuer.protocol === 'http:', signal });
  const client = (config) => ({ client_id: config.clientId, id_token_signed_response_alg: ALGORITHMS, [oauth.clockTolerance]: CLOCK_TOLERANCE_SECONDS });

  // Reusing the metadata object also reuses the library's JWKS cache (5 minutes, refetched for an unknown kid).
  async function discover(config, signal) {
    if (discovered?.issuer === config.issuer.href && now() - discovered.at < DISCOVERY_TTL_MS) return discovered.as;
    const as = await oauth.processDiscoveryResponse(config.issuer, await oauth.discoveryRequest(config.issuer, io(config, signal)));
    const authorize = origin(as.authorization_endpoint);
    if (!authorize || (authorize.protocol === 'http:' && config.issuer.protocol !== 'http:')) throw new Error('Unsafe authorization endpoint');
    discovered = { issuer: config.issuer.href, as, at: now() };
    return as;
  }

  const finish = (headers, outcome) => {
    headers.set('Location', outcome ? '/mail/?signin=' + outcome : '/mail/');
    return new Response(null, { status: 303, headers });
  };

  async function login(req, record) {
    const config = settings();
    const headers = new Headers(noStore);
    const deny = (reason) => { record('signin_denied', 'reader', { reason }); return finish(headers, 'failed'); };
    if (config.invalid) return deny('not_configured');
    // Starting sign-in ends the session this browser holds. This is a same-origin navigation, so the Strict cookie
    // arrives here; it would not arrive at the callback, which the provider reaches by a cross-site redirect.
    // A link or image from another site must not sign anyone out, so only requests that browsers mark as the inbox's own do.
    const site = req.headers.get('sec-fetch-site');
    const previous = !site || site === 'same-origin' || site === 'none' ? readCookie(req, SESSION_COOKIE) : '';
    if (RANDOM.test(previous)) {
      try { await store().delete(sessionKey(previous)); } catch { record('storage_unavailable', 'reader'); return finish(headers, 'failed'); }
      headers.append('Set-Cookie', cookie(SESSION_COOKIE, '', 0, 'Strict'));
    }
    let as;
    try { as = await discover(config); } catch (error) { return deny(unreachable(error) ? 'idp_unavailable' : 'not_configured'); }
    const state = oauth.generateRandomState(), nonce = oauth.generateRandomNonce(), verifier = oauth.generateRandomCodeVerifier();
    const target = new URL(as.authorization_endpoint);
    for (const [name, value] of Object.entries({ response_type: 'code', client_id: config.clientId, redirect_uri: config.redirectUri, scope: config.scope,
      state, nonce, code_challenge: await oauth.calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256' })) target.searchParams.set(name, value);
    headers.set('Location', target.href);
    headers.append('Set-Cookie', cookie(TRANSACTION_COOKIE, [state, nonce, verifier].join('.'), TRANSACTION_SECONDS, 'Lax'));
    return new Response(null, { status: 302, headers });
  }

  async function callback(req, record) {
    const config = settings();
    const headers = new Headers(noStore);
    // Single use: the transaction ends here whatever the outcome.
    headers.append('Set-Cookie', cookie(TRANSACTION_COOKIE, '', 0, 'Lax'));
    const deny = (reason, actor) => {
      record('signin_denied', 'reader', { reason, actor });
      return finish(headers, reason === 'no_role' || reason === 'email_unverified' ? 'denied' : 'failed');
    };
    if (config.invalid) return deny('not_configured');
    const transaction = readCookie(req, TRANSACTION_COOKIE).split('.');
    if (transaction.length !== 3 || !transaction.every((part) => RANDOM.test(part))) return deny('no_transaction');
    const [state, nonce, verifier] = transaction;
    const signal = AbortSignal.timeout(FETCH_DEADLINE_MS);
    let as, claims, stage = 'discovery';
    try {
      as = await discover(config, signal);
      stage = 'callback_invalid';
      const params = oauth.validateAuthResponse(as, client(config), new URL(req.url), state);
      stage = 'token_rejected';
      const response = await oauth.authorizationCodeGrantRequest(as, client(config),
        config.clientSecret ? oauth.ClientSecretBasic(config.clientSecret) : oauth.None(), params, config.redirectUri, verifier, io(config, signal));
      stage = 'id_token_invalid';
      const result = await oauth.processAuthorizationCodeResponse(as, client(config), response, { expectedNonce: nonce, requireIdToken: true });
      await oauth.validateApplicationLevelSignature(as, response, io(config, signal));
      claims = oauth.getValidatedIdTokenClaims(result);
    } catch (error) {
      if (error instanceof oauth.AuthorizationResponseError) return deny('idp_error');
      if (error instanceof oauth.ResponseBodyError) return deny('token_rejected');
      if (unreachable(error)) return deny('idp_unavailable');
      if (stage !== 'discovery') log(`OIDC sign-in refused (${stage}): ${refusal(error)}`);
      return deny(stage === 'discovery' ? 'not_configured' : stage);
    }
    const actor = actorId(claims.iss, claims.sub);
    const { role, denied } = roleFor(config, claims);
    if (denied) return deny(denied, actor);
    const s = store();
    try {
      // A new random ID at every sign-in, so a session ID is never reused or chosen by someone else.
      const id = randomBytes(32).toString('base64url');
      const created = now();
      const name = [claims.name, claims.preferred_username, claims.email].find((v) => typeof v === 'string' && v) ?? '';
      const session = { actor, role, name: name.slice(0, 120), config: config.fingerprint, created, expires: created + config.sessionMs };
      if (!await writeJSON(s, sessionKey(id), session, { onlyIfNew: true })) throw new Error('Session collision');
      headers.append('Set-Cookie', cookie(SESSION_COOKIE, id, config.sessionMs / 1000, 'Strict'));
    } catch {
      record('storage_unavailable', 'reader');
      return finish(headers, 'failed');
    }
    record('signin_succeeded', 'reader', { actor, role });
    await sweep(s).catch(() => { /* Cleanup is retried at the next sign-in. */ });
    return finish(headers);
  }

  // Browsers drop the cookie when its session expires, so expired records are seldom presented again.
  // Clear them at each sign-in: one query for PostgreSQL, one read per session record for Blobs.
  async function sweep(s) {
    if (s.deleteExpiredSessions) return s.deleteExpiredSessions(now());
    const { blobs = [] } = (await s.list?.({ prefix: 'security/session/' })) ?? {};
    for (const { key } of blobs) {
      const session = await s.get(key, { type: 'json' });
      if (session && !(session.expires > now())) await s.delete(key);
    }
  }

  // Cookies are ambient, so cookie-authenticated requests must come from the inbox's own pages.
  function sameOrigin(req, config) {
    const site = req.headers.get('sec-fetch-site');
    if (site && site !== 'same-origin') return false;
    return req.method === 'GET' || req.method === 'HEAD' || req.headers.get('origin') === config.site;
  }

  async function lookup(id, config) {
    if (!RANDOM.test(id)) return null;
    const s = store();
    const key = sessionKey(id);
    const session = await s.get(key, { type: 'json' });
    if (!session || !/^[0-9a-f]{16}$/.test(session.actor) || !['reader', 'admin'].includes(session.role)) return null;
    if (!(session.expires > now()) || !(now() < session.created + config.sessionMs) || session.config !== config.fingerprint) { await s.delete(key); return null; }
    return { key, session };
  }

  return {
    enabled,

    /** Routes under /mail/auth/. They do not exist while OIDC is off. */
    async route(req, record) {
      const { pathname } = new URL(req.url);
      if (!enabled()) return new Response('not found', { status: 404 });
      if (pathname === '/mail/auth/login' && req.method === 'GET') return login(req, record);
      if (pathname === '/mail/auth/callback' && req.method === 'GET') return callback(req, record);
      if (pathname === '/mail/auth/logout' && req.method === 'POST') {
        const config = settings();
        const headers = new Headers({ ...noStore, 'Content-Type': 'application/json' });
        headers.append('Set-Cookie', cookie(SESSION_COOKIE, '', 0, 'Strict'));
        // Neither the origin check nor the delete needs a valid OIDC configuration, so a record never outlives its sign-out.
        if (!sameOrigin(req, config.invalid ? { site: origin(setting('MAIL_SITE_URL'))?.origin } : config)) { record('access_denied', 'reader', { reason: 'origin' }); return json({ error: 'Sign out from the inbox page.' }, 403); }
        try {
          const id = readCookie(req, SESSION_COOKIE);
          if (config.invalid) { if (RANDOM.test(id)) await store().delete(sessionKey(id)); }
          else {
            const found = await lookup(id, config);
            if (found) { await store().delete(found.key); record('signout', 'reader', { actor: found.session.actor }); }
          }
        } catch { record('storage_unavailable', 'reader'); return json({ error: 'Sign-out could not be saved. Please retry.' }, 503); }
        return new Response('{"ok":true}', { headers });
      }
      return new Response('not found', { status: 404 });
    },

    /** For API requests without an Authorization header while OIDC is on: { principal } or { response }. */
    async authenticate(req, record) {
      const config = oidcSettings(setting);
      const id = readCookie(req, SESSION_COOKIE);
      if (config.invalid || !id) return { response: json({ error: 'Sign in to open this inbox.' }, 401) };
      let found;
      try { found = await lookup(id, config); } catch {
        record('storage_unavailable', 'reader');
        return { response: json({ error: 'Authentication storage is unavailable. Please retry.' }, 503) };
      }
      if (!found) { record('auth_rejected', 'reader', { reason: 'session' }); return { response: json({ error: 'Your session has ended. Sign in again.' }, 401) }; }
      const { actor, role, name, expires } = found.session;
      if (!sameOrigin(req, config)) { record('access_denied', 'reader', { actor, reason: 'origin' }); return { response: json({ error: 'This request must come from the inbox page.' }, 403) }; }
      return { principal: { method: 'oidc', actor, role, name, expiresAt: expires } };
    },
  };
}
