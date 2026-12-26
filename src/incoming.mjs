import { createHash, createHmac, randomUUID } from 'node:crypto';
import { same } from './security.mjs';

export const MAX_WEBHOOK_BYTES = 5_000_000;

export class InvalidMail extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

const text = (value, fallback = '') => {
  if (value == null) return fallback;
  if (typeof value !== 'string') throw new InvalidMail('Message text fields must be strings.');
  return value;
};
const addresses = (field) => {
  if (field == null) return '';
  if (typeof field === 'string') return field;
  if (!Array.isArray(field.value)) return text(field.text);
  return field.value.map((v) => v && (v.name ? `${text(v.name)} <${text(v.address)}>` : text(v.address))).filter(Boolean).join(', ');
};
// Only the addresses the provider parsed, never display text: a display name can itself look like an address.
const parsed = (field) => !Array.isArray(field?.value) ? [] : field.value.flatMap((v) => Array.isArray(v?.group) ? v.group : [v])
  .map((v) => v?.address).filter((a) => typeof a === 'string' && a).slice(0, 100).map((a) => a.slice(0, 320));
const result = (check) => {
  const value = check?.status?.result ?? check?.result ?? (Array.isArray(check?.results) ? check.results[0]?.status?.result : undefined);
  // Result codes are short words such as pass or softfail; the list repeats them for every message.
  return typeof value === 'string' ? value.slice(0, 32) : undefined;
};

/** Bound the actual streamed body, including requests without Content-Length. null when there is no body. */
export async function readBody(req, max, tooLarge) {
  if (Number(req.headers.get('content-length')) > max) throw new InvalidMail(tooLarge, 413);
  const reader = req.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > max) {
      await reader.cancel();
      throw new InvalidMail(tooLarge, 413);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

/** With a signing key, the body must carry Forward Email's X-Webhook-Signature: the hex HMAC-SHA256 of these exact bytes. */
export async function readIncoming(req, signingKey = '') {
  if (!/^application\/json(?:\s*;|$)/i.test(req.headers.get('content-type') || '')) throw new InvalidMail('Use application/json with parsed email content.', 415);
  const body = await readBody(req, MAX_WEBHOOK_BYTES, 'Message exceeds the 5 MB webhook limit.');
  if (!body) throw new InvalidMail('A parsed email object is required.');
  // A pasted key can end in a newline, and a blank one means off. 401 rather than 403 or 404: Forward Email defers it
  // with a temporary SMTP error, so a key mix-up delays mail instead of bouncing it at once.
  const key = signingKey.trim();
  if (key && !same((req.headers.get('x-webhook-signature') ?? '').trim().toLowerCase(), createHmac('sha256', key).update(body).digest('hex'))) {
    throw new InvalidMail('Webhook signature does not match.', 401);
  }
  let msg;
  try { msg = JSON.parse(body.toString('utf8')); }
  catch { throw new InvalidMail('Invalid JSON. Send parsed email with raw=false.'); }
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) throw new InvalidMail('A parsed email object is required.');
  if (msg.recipients != null && (!Array.isArray(msg.recipients) || msg.recipients.some((v) => typeof v !== 'string'))) throw new InvalidMail('Recipients must be an array of email addresses.');
  if (msg.attachments != null && !Array.isArray(msg.attachments)) throw new InvalidMail('Attachments must be an array.');
  const subject = text(msg.subject);
  const item = {
    receivedAt: Date.now(), date: text(msg.date), messageId: text(msg.messageId),
    from: addresses(msg.from), to: addresses(msg.to), cc: addresses(msg.cc),
    recipients: msg.recipients ?? [], replyTo: addresses(msg.replyTo),
    // For reply threading. mailparser gives one string or an array; anything else is ignored, never refused.
    references: [msg.references].flat().filter((v) => typeof v === 'string').join(' ').slice(0, 20_000),
    // A subject of only spaces counts as none. Any other is kept as sent.
    subject: subject.trim() ? subject : '(no subject)', text: text(msg.text),
    // mailparser also uses false when a message has no HTML alternative.
    html: msg.html === false ? '' : text(msg.html),
    // signed: true only when a valid signature over this body was checked. Without one, anyone holding the hook URL could
    // have written these results, so the reader never shows them as verified.
    auth: { spf: result(msg.spf), dkim: result(msg.dkim), dmarc: result(msg.dmarc), ...(key ? { signed: true } : {}) },
    // Parsed addresses for replies and for recognising our own sent mail, and the (organizational) From domain the
    // DMARC result applies to, as the provider's mailauth reports it.
    addresses: { from: parsed(msg.from), to: parsed(msg.to), cc: parsed(msg.cc), replyTo: parsed(msg.replyTo) },
    dmarcDomain: [msg.dmarc?.status?.header?.from, msg.dmarc?.domain].find((v) => typeof v === 'string')?.trim().replace(/[A-Z]+/g, (c) => c.toLowerCase()).slice(0, 253) ?? '',
    attachments: (msg.attachments ?? []).map((a) => {
      if (!a || typeof a !== 'object') throw new InvalidMail('Invalid attachment.');
      const content = a.content?.data ?? a.content ?? [];
      let bytes;
      if (Array.isArray(content) && content.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) bytes = Buffer.from(content);
      else if (typeof content === 'string' && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(content)) bytes = Buffer.from(content, 'base64');
      else throw new InvalidMail('Attachment content must be a byte array or base64.');
      return { filename: text(a.filename) || 'attachment', contentType: text(a.contentType) || 'application/octet-stream', size: bytes.length, data: bytes.toString('base64') };
    }),
  };
  // The same Message-ID can be used for different recipients or different bodies.
  // Exclude delivery time and authentication reports, which may change on retries.
  const fingerprint = [item.messageId, [...item.recipients].sort(), item.date, item.from, item.to, item.cc, item.replyTo, item.subject, item.text, item.html, item.attachments];
  item.id = item.messageId
    ? 'mail-' + createHash('sha256').update(JSON.stringify(fingerprint)).digest('hex').slice(0, 32)
    : `${Date.now().toString(36).padStart(9, '0')}-${randomUUID().slice(0, 8)}`;
  return item;
}
