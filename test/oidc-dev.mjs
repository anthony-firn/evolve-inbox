#!/usr/bin/env node
// A local inbox and mock identity provider with fictional mail, for trying IdP sign-in and for browser tests.
// Development only: nothing here is deployed, and no real account or secret is used.
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { messages } from '../demo/messages.mjs';
import { createInbox } from '../src/inbox.mjs';
import { memoryStore } from './memory-store.mjs';
import { createMockIdp } from './mock-idp.mjs';

async function toRequest(req, origin) {
  const body = ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(await Array.fromAsync(req));
  return new Request(origin + req.url, { method: req.method, headers: req.headers, body });
}
async function send(res, response) {
  const cookies = response.headers.getSetCookie();
  res.writeHead(response.status, { ...Object.fromEntries(response.headers), ...(cookies.length ? { 'set-cookie': cookies } : {}) });
  res.end(Buffer.from(await response.arrayBuffer()));
}

export async function startOidcDev({ inboxPort = 0, idpPort = 0, audit } = {}) {
  const servers = [createServer(), createServer()];
  await Promise.all(servers.map((server, i) => new Promise((resolve, reject) => server.once('error', reject).listen([idpPort, inboxPort][i], '127.0.0.1', resolve))));
  // The provider is "localhost" and the inbox "127.0.0.1": different sites, so SameSite behaves as in production.
  const issuer = `http://localhost:${servers[0].address().port}`;
  const site = `http://127.0.0.1:${servers[1].address().port}`;
  const idp = createMockIdp({ issuer, clientId: 'evolve-inbox-dev' });
  const settings = {
    MAIL_SITE_URL: site, MAIL_LABEL: 'Example Team', MAIL_DOMAIN: 'example.com', MAIL_HOOK_SECRET: randomBytes(32).toString('hex'),
    MAIL_PASSWORD_LOGIN: 'off', MAIL_OIDC_ENABLED: 'true', MAIL_OIDC_ISSUER: issuer, MAIL_OIDC_CLIENT_ID: idp.clientId,
    MAIL_OIDC_ROLES: JSON.stringify({ admin: ['inbox-admins'], reader: ['inbox-readers'] }),
  };
  const store = memoryStore([['index', messages.map((m) => ({ ...m, attachments: m.attachments.length }))], ...messages.map((m) => ['msg/' + m.id, m])]);
  const events = [];
  const inbox = createInbox({ store: () => store, setting: (name) => settings[name] ?? '', fetch: idp.fetch, audit: (event) => { events.push(event); audit?.(event); } });
  servers[0].on('request', async (req, res) => send(res, await idp.handle(await toRequest(req, issuer))));
  servers[1].on('request', async (req, res) => send(res, await inbox(await toRequest(req, site), { ip: req.socket.remoteAddress })));
  return { idp, issuer, site, store, events, close: () => Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve)))) };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dev = await startOidcDev({ inboxPort: Number(process.env.PORT || 4195), idpPort: Number(process.env.IDP_PORT || 4196), audit: (event) => console.log(JSON.stringify(event)) });
  console.log(`Open ${dev.site}/mail and choose "Sign in with your organization".`);
  console.log(`Mock identity provider: ${dev.issuer}. Fictional people: Avery (admin), Riley (reader), Casey (no inbox group).`);
  console.log('Audit events print below. Press Ctrl+C to stop.');
}
