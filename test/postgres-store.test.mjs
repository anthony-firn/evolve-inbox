import assert from 'node:assert/strict';
import { test } from 'node:test';
import { metadata } from '../src/mail-store.mjs';
import { createPostgresStore } from '../src/postgres-store.mjs';

// PostgreSQL refuses U+0000 in text and jsonb, and unpaired surrogates in jsonb (test/postgres.integration.mjs).
test('PostgreSQL parameters never carry U+0000 or unpaired surrogates from a sender', async () => {
  const calls = [];
  const store = createPostgresStore({ query: async (sql, params) => { calls.push(params); return { rowCount: 1, rows: [] }; } });
  await store.receiveMessage({ id: 'mail-000000000001', receivedAt: 1, from: 'A\u0000 <a@example.org>', to: 'b@example.org', recipients: ['b@example.org'],
    subject: 'Bad\u0000subject\ud800', text: 'Text\u0000', html: '<p>\udc00</p>', attachments: [{ filename: 'a\u0000.txt' }], auth: { spf: 'pass\u0000' } });
  for (const value of calls[0].filter((v) => typeof v === 'string')) {
    assert.ok(!value.includes('\u0000') && value.isWellFormed());
    assert.doesNotMatch(value, /\\u0000|\\ud[89a-f]/i);
  }
  const content = JSON.parse(calls[0][8]);
  assert.equal(content.subject, 'Bad\ufffdsubject\ufffd');
  assert.equal(content.attachments[0].filename, 'a\ufffd.txt');
  assert.equal(content.id, 'mail-000000000001');
});

// String.prototype.toWellFormed is Node 20+. An older function runtime must still store mail, not 503 every delivery.
test('without String.prototype.toWellFormed, list and PostgreSQL values still replace unpaired surrogates', async () => {
  const odd = { id: 'mail-000000000002', receivedAt: 1, from: 'x\ud800 <a@example.org>', to: '', recipients: ['b@example.org'],
    subject: 'a\udc00b\ud83d\ude00c\ud83d', text: '\ud800\ud800\udc00', html: '', attachments: [], auth: {} };
  const run = async () => {
    const calls = [];
    await createPostgresStore({ query: async (sql, params) => { calls.push(params); return { rowCount: 1, rows: [] }; } }).receiveMessage(odd);
    return { list: metadata(odd), params: calls[0] };
  };
  const native = await run();
  const descriptor = Object.getOwnPropertyDescriptor(String.prototype, 'toWellFormed');
  delete String.prototype.toWellFormed;
  try {
    assert.equal(''.toWellFormed, undefined);
    const fallback = await run();
    assert.deepEqual(fallback, native);
    assert.equal(fallback.list.subject, 'a\ufffdb\ud83d\ude00c\ufffd');
    assert.equal(fallback.list.preview, '\ufffd\ud800\udc00');
  } finally { Object.defineProperty(String.prototype, 'toWellFormed', descriptor); }
});
