// End-to-end check of a running self-hosted inbox (compose.yml), over HTTP, with one fictional message.
//   docker compose up -d --build --wait && node --env-file=.env test/compose.smoke.mjs
// Reads MAIL_PASSWORD and MAIL_HOOK_SECRET from the environment, never from arguments.
// MAIL_BASE_URL defaults to http://127.0.0.1:4195. The message it delivers is deleted at the end.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

const base = process.env.MAIL_BASE_URL || 'http://127.0.0.1:4195';
const { MAIL_PASSWORD: password, MAIL_HOOK_SECRET: hookSecret } = process.env;
if (!password || !hookSecret) throw new Error('Set MAIL_PASSWORD and MAIL_HOOK_SECRET, for example with node --env-file=.env');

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
assert.equal((await listed(delivery.subject)).length, 0, 'a refused delivery stores nothing');

const together = await Promise.all(Array.from({ length: 5 }, () => deliver(hookSecret, delivery)));
assert.deepEqual(together.map((r) => r.status), [200, 200, 200, 200, 200], 'every copy is acknowledged');
const [first, ...extra] = await listed(delivery.subject);
assert.ok(first, 'the delivery is listed');
assert.equal(extra.length, 0, 'five simultaneous copies are stored once');

// A late retry, as after a timeout, reporting a different SPF result: still one message, first receipt time kept.
assert.equal((await deliver(hookSecret, { ...delivery, spf: { result: 'softfail' } })).status, 200);
const after = await listed(delivery.subject);
assert.equal(after.length, 1, 'a late retry is not stored again');
assert.equal(after[0].receivedAt, first.receivedAt, 'the first receipt time is kept');

const stored = await fetch(`${base}/mail/api/messages/${first.id}`, { headers: reader });
assert.equal(stored.status, 200);
assert.equal((await stored.json()).text, delivery.text, 'the body is stored as sent');

assert.equal((await fetch(`${base}/mail/api/messages/${first.id}`, { method: 'DELETE', headers: reader })).status, 200);
assert.equal((await listed(delivery.subject)).length, 0, 'the smoke-test message is deleted');
console.log(JSON.stringify({ ok: true, base, deliveries: 6, stored: 1, deleted: true }));
