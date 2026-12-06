// End-to-end check of a running self-hosted inbox (compose.yml), over HTTP, with one fictional message.
//   docker compose up -d --build --wait && node --env-file=.env test/compose.smoke.mjs
// Reads the same .env as Compose, never arguments. MAIL_BASE_URL defaults to http://127.0.0.1:4195.
// The checks follow the settings, so a pass also shows that Compose handed them to the inbox:
// - always: a wrong hook secret gets a 404;
// - MAIL_HOOK_SECRET_PREVIOUS before MAIL_HOOK_SECRET_PREVIOUS_UNTIL: copies sent through the old and the new
//   hook secret are all accepted; after the deadline the old secret gets a 404;
// - MAIL_PASSWORD_LOGIN=off: the shared password gets a 401, and nothing is delivered (nothing could delete it);
// - otherwise: six copies of one delivery are stored once with the first receipt time, then deleted.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

const env = process.env;
const base = env.MAIL_BASE_URL || 'http://127.0.0.1:4195';
const { MAIL_PASSWORD: password, MAIL_HOOK_SECRET: hookSecret } = env;
if (!password || !hookSecret) throw new Error('Set MAIL_PASSWORD and MAIL_HOOK_SECRET, for example with node --env-file=.env');
const previousSecret = env.MAIL_HOOK_SECRET_PREVIOUS || '';
const rotating = !!previousSecret && Date.parse(env.MAIL_HOOK_SECRET_PREVIOUS_UNTIL || '') > Date.now();
const passwordOff = (env.MAIL_PASSWORD_LOGIN || '').trim().toLowerCase() === 'off';
const checked = [];

const reader = { Authorization: 'Bearer ' + password };
const deliver = (secret, body) => fetch(`${base}/mail/hook/${encodeURIComponent(secret)}`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
});
const listed = async (subject) => {
  const response = await fetch(`${base}/mail/api/messages`, { headers: reader });
  assert.equal(response.status, 200, 'the reader password lists messages');
  return (await response.json()).filter((m) => m.subject === subject);
};

// A Forward Email-style parsed message. Example domains only.
const run = randomUUID();
const delivery = {
  messageId: `<smoke-${run}@example.org>`,
  date: new Date().toISOString(),
  from: { value: [{ name: 'Smoke Test', address: 'sender@example.org' }] },
  to: { value: [{ address: 'hello@example.com' }] },
  recipients: ['hello@example.com'],
  subject: `Evolve Inbox smoke test ${run}`,
  text: 'Fictional message sent by test/compose.smoke.mjs.',
  spf: { result: 'pass' },
};

assert.equal((await deliver('not-the-hook-secret', delivery)).status, 404, 'a wrong hook secret is refused');
checked.push('wrong hook secret: 404');
if (previousSecret && !rotating) {
  assert.equal((await deliver(previousSecret, delivery)).status, 404, 'the previous hook secret is refused after its deadline');
  checked.push('previous hook secret after its deadline: 404');
}

if (passwordOff) {
  const response = await fetch(`${base}/mail/api/messages`, { headers: reader });
  assert.equal(response.status, 401, 'MAIL_PASSWORD_LOGIN=off refuses the shared password');
  checked.push('shared password with MAIL_PASSWORD_LOGIN=off: 401');
} else {
  assert.equal((await listed(delivery.subject)).length, 0, 'a refused delivery stores nothing');
  // During a staged rotation the provider may still use the old hook URL; both must reach the same message.
  const secrets = rotating ? [hookSecret, previousSecret] : [hookSecret];
  const together = await Promise.all(Array.from({ length: 5 }, (_, n) => deliver(secrets[n % secrets.length], delivery)));
  assert.deepEqual(together.map((r) => r.status), [200, 200, 200, 200, 200], 'every copy is acknowledged');
  const [first, ...extra] = await listed(delivery.subject);
  assert.ok(first, 'the delivery is listed');
  assert.equal(extra.length, 0, 'five simultaneous copies are stored once');

  // A late retry, as after a timeout, reporting a different SPF result: still one message, first receipt time kept.
  assert.equal((await deliver(secrets.at(-1), { ...delivery, spf: { result: 'softfail' } })).status, 200);
  const after = await listed(delivery.subject);
  assert.equal(after.length, 1, 'a late retry is not stored again');
  assert.equal(after[0].receivedAt, first.receivedAt, 'the first receipt time is kept');

  const stored = await fetch(`${base}/mail/api/messages/${first.id}`, { headers: reader });
  assert.equal(stored.status, 200);
  assert.equal((await stored.json()).text, delivery.text, 'the body is stored as sent');

  assert.equal((await fetch(`${base}/mail/api/messages/${first.id}`, { method: 'DELETE', headers: reader })).status, 200);
  assert.equal((await listed(delivery.subject)).length, 0, 'the smoke-test message is deleted');
  checked.push(rotating ? 'old and new hook secrets during rotation: six copies stored once, then deleted'
    : 'six copies stored once, then deleted');
}
console.log(JSON.stringify({ ok: true, base, checked }));
