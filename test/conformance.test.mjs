// Runs the evolve-mail/1 conformance checks against this inbox over real HTTP: once with sending off, and once with
// sending on behind MAIL_SITE_URL, the way an inbox on its own mail subdomain runs. The provider is never called.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, test } from 'node:test';
import { createInbox } from '../src/inbox.mjs';
import { conformance } from './conformance/evolve-mail-1.mjs';
import { memoryStore } from './memory-store.mjs';

async function serve(settings) {
  const store = memoryStore();
  const handle = createInbox({ store: () => store, setting: (k) => settings[k] ?? '', audit: () => {},
    fetch: async () => { throw new Error('conformance checks must never reach a mail provider'); } });
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const response = await handle(new Request(`http://${req.headers.host}${req.url}`, { method: req.method, headers: req.headers,
      ...(chunks.length ? { body: Buffer.concat(chunks) } : {}) }), { ip: '127.0.0.1' });
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

const base = { MAIL_PASSWORD: 'conformance-password', MAIL_HOOK_SECRET: 'conformance-hook' };
const reader = 'https://reader.example.test';
const off = await serve({ ...base, MAIL_READER_ORIGINS: reader });
conformance({ base: off, password: base.MAIL_PASSWORD, hook: base.MAIL_HOOK_SECRET, readerOrigin: reader, label: 'sending off' });
const on = await serve({ ...base, MAIL_SITE_URL: 'https://mail.example.test', MAIL_READER_ORIGINS: `${reader}, https://www.example.test/`,
  MAIL_SEND_FROM: 'Morgan <hello@example.test>' });
conformance({ base: on, password: base.MAIL_PASSWORD, hook: base.MAIL_HOOK_SECRET, readerOrigin: 'https://www.example.test', label: 'sending on' });

test('discovery lists what is on', async () => {
  const features = async (url) => (await (await fetch(url + '/mail/api/info')).json()).features;
  assert.deepEqual(await features(off), ['cursor', 'sent', 'password']);
  assert.deepEqual(await features(on), ['cursor', 'sent', 'send', 'password']);
});
