import { setTimeout } from 'node:timers/promises';

// Conditional writes in some Blobs SDK versions report a failed write as modified
// with an empty ETag. Never acknowledge delivery unless storage confirms the write.
export async function writeJSON(store, key, value, conditions) {
  const result = await store.setJSON(key, value, conditions);
  if (!result || (result.modified && !result.etag)) throw new Error('Storage did not confirm the write');
  return result.modified;
}

/** Keep the existing index format, but never overwrite another delivery's changes. The sent list uses the same pattern. */
export async function updateIndex(store, change, key = 'index') {
  for (let attempt = 0; attempt < 16; attempt++) {
    const entry = await store.getWithMetadata(key, { type: 'json' });
    if (entry && !entry.etag) throw new Error('Storage did not provide an index version');
    const index = entry?.data ?? [];
    const next = change(index);
    if (next === index) return;
    if (await writeJSON(store, key, next, entry ? { onlyIfMatch: entry.etag } : { onlyIfNew: true })) return;
    await setTimeout(5 + Math.random() * Math.min(100, (attempt + 1) * 10));
  }
  throw new Error('Inbox is busy; delivery must be retried');
}

// Unpaired surrogates become U+FFFD. toWellFormed is Node 20+; an older function runtime uses the same replacement by hand.
export const wellFormed = (value) => value.toWellFormed?.() ??
  value.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '\ufffd');

// Listing fields come from the sender. One line of at most `max` characters each keeps an entry under
// about 2.5 KB of JSON, so a few huge headers cannot break the 2,000-entry list. The message keeps the full values.
// Trimmed, so a value of only spaces is empty and falls back like a missing one.
export const line = (value, max) => wellFormed(value.replace(/[\s\p{Cc}]+/gu, ' ').trim().slice(0, max));

export function metadata(item) {
  return {
    id: item.id, receivedAt: item.receivedAt, from: line(item.from, 200),
    to: line(item.recipients.join(', ') || item.to, 200), subject: line(item.subject, 200),
    preview: line(item.text, 140),
    attachments: item.attachments.length, auth: item.auth,
  };
}
