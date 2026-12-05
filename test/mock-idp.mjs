// A minimal OpenID Connect provider for tests and local development. Never deploy it.
// It issues authorization codes with PKCE and ES256-signed ID tokens from a key generated in memory,
// and lets tests tamper with the next ID token to prove the inbox refuses it.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

/** Fictional people. Groups match the example role mapping in the docs. */
export const people = {
  avery: { sub: 'mock-user-avery', name: 'Avery Example', email: 'avery@example.com', email_verified: true, groups: ['inbox-admins', 'inbox-readers'] },
  riley: { sub: 'mock-user-riley', name: 'Riley Example', email: 'riley@example.com', email_verified: true, groups: ['inbox-readers'] },
  casey: { sub: 'mock-user-casey', name: 'Casey Example', email: 'casey@example.com', email_verified: true, groups: ['contractors'] },
};

const b64u = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
const escape = (value) => String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function createKey(kid) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' } };
}

export function signJwt(claims, key, header = {}) {
  const input = `${b64u({ alg: 'ES256', typ: 'JWT', kid: key.kid, ...header })}.${b64u(claims)}`;
  return `${input}.${sign('sha256', Buffer.from(input), { key: key.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
}

export function createMockIdp({ issuer = 'https://idp.example.test', clientId = 'evolve-inbox-test', clientSecret = '' } = {}) {
  const codes = new Map();
  const idp = {
    issuer, clientId, clientSecret, people,
    key: createKey('mock-key-1'),
    published: null, // JWKS keys override, for rotation tests
    metadata: {}, // discovery overrides
    tamper: null, // (claims, idp) => ID token string, applied to the next token only
    requests: [],
  };
  const discovery = () => ({
    issuer, authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks',
    response_types_supported: ['code'], subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['ES256'],
    code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: [clientSecret ? 'client_secret_basic' : 'none'],
    authorization_response_iss_parameter_supported: true, ...idp.metadata,
  });
  const oauthError = (error, status = 400) => Response.json({ error }, { status, headers: { 'Cache-Control': 'no-store' } });

  function authorize(url) {
    const q = url.searchParams;
    if (q.get('client_id') !== clientId || q.get('response_type') !== 'code' || q.get('code_challenge_method') !== 'S256' ||
        !q.get('code_challenge') || !q.get('redirect_uri') || !q.get('state') || !q.get('nonce')) return new Response('invalid authorization request', { status: 400 });
    const back = new URL(q.get('redirect_uri'));
    back.searchParams.set('state', q.get('state'));
    back.searchParams.set('iss', issuer);
    const user = q.get('user');
    if (user === 'deny') back.searchParams.set('error', 'access_denied');
    else if (people[user]) {
      const code = randomBytes(24).toString('base64url');
      codes.set(code, { person: people[user], nonce: q.get('nonce'), challenge: q.get('code_challenge'), redirectUri: q.get('redirect_uri'), used: false });
      back.searchParams.set('code', code);
    } else {
      const choices = Object.entries(people).map(([id, p]) => {
        const next = new URL(url); next.searchParams.set('user', id);
        return `<li><a href="${escape(next.href)}">${escape(p.name)}</a> · groups: ${escape(p.groups.join(', '))}</li>`;
      }).join('');
      return new Response(`<!doctype html><meta charset="utf-8"><title>Mock identity provider</title><h1>Mock identity provider</h1><p>Fictional people for local testing. Choose who signs in:</p><ul>${choices}</ul>`,
        { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
    }
    return new Response(null, { status: 302, headers: { Location: back.href, 'Cache-Control': 'no-store' } });
  }

  async function token(request) {
    const form = new URLSearchParams(await request.text());
    const basic = /^Basic (.+)$/.exec(request.headers.get('authorization') ?? '');
    const [id, secret] = basic ? Buffer.from(basic[1], 'base64').toString().split(':').map(decodeURIComponent) : [form.get('client_id'), ''];
    if (id !== clientId || secret !== clientSecret) return oauthError('invalid_client', 401);
    const grant = codes.get(form.get('code'));
    if (form.get('grant_type') !== 'authorization_code' || !grant || grant.used || grant.redirectUri !== form.get('redirect_uri')) return oauthError('invalid_grant');
    grant.used = true; // Codes are single use.
    if (createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url') !== grant.challenge) return oauthError('invalid_grant');
    const now = Math.floor(Date.now() / 1000);
    const { sub, name, email, email_verified, groups } = grant.person;
    const claims = { iss: issuer, sub, aud: clientId, iat: now, exp: now + 300, nonce: grant.nonce, name, email, email_verified, groups };
    const tamper = idp.tamper; idp.tamper = null;
    const id_token = tamper ? tamper(claims, idp) : signJwt(claims, idp.key);
    return Response.json({ access_token: randomBytes(24).toString('base64url'), token_type: 'Bearer', expires_in: 300, id_token }, { headers: { 'Cache-Control': 'no-store' } });
  }

  /** Handles a Fetch API Request for any endpoint under the issuer. */
  idp.handle = async (request) => {
    const url = new URL(request.url);
    idp.requests.push(url.pathname);
    const path = url.pathname.slice(new URL(issuer).pathname.replace(/\/$/, '').length);
    if (path === '/.well-known/openid-configuration') return Response.json(discovery());
    if (path === '/jwks') return Response.json({ keys: idp.published ?? [idp.key.jwk] });
    if (path === '/authorize' && request.method === 'GET') return authorize(url);
    if (path === '/token' && request.method === 'POST') return token(request);
    return new Response('not found', { status: 404 });
  };
  /** A fetch function for the inbox that reaches this provider in process, without a network. */
  idp.fetch = (url, init) => idp.handle(new Request(url, init));
  return idp;
}
