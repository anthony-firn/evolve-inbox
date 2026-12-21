import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { BlockList, isIP } from 'node:net';

export const AUTH_WINDOW_MS = 60_000;
export const AUTH_SLOTS = 20;
export const AUTH_BUCKETS = 256;

export function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !b) return false;
  return timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());
}

// A previous credential is accepted only with an explicit, near-term UTC deadline.
export function credential(value, name, setting, now = Date.now()) {
  if (same(value, setting(name))) return 'current';
  const previous = setting(name + '_PREVIOUS');
  const deadline = setting(name + '_PREVIOUS_UNTIL');
  const until = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(deadline) ? Date.parse(deadline) : NaN;
  const other = name === 'MAIL_PASSWORD' ? 'MAIL_HOOK_SECRET' : 'MAIL_PASSWORD';
  if (setting(name) && previous && !same(previous, setting(other)) && !same(previous, setting(other + '_PREVIOUS')) &&
      until > now && until <= now + 86_400_000 && same(value, previous)) return 'previous';
  return null;
}

/** Reserve before checking credentials. No counters or read-modify-write increments.
 * Fixed buckets bound storage; collisions and clients behind NAT share a budget.
 * Only context.ip is trusted: Netlify's, or the self-hosted server's socket peer (clientAddress). Headers never
 * select a bucket here.
 */
export async function reserveAuthentication(store, context, secret, now = Date.now()) {
  const ip = typeof context?.ip === 'string' && isIP(context.ip) ? context.ip : 'unknown';
  const bucket = createHmac('sha256', secret || 'unconfigured').update(ip).digest().readUInt16BE(0) % AUTH_BUCKETS;
  let retryAt = now + AUTH_WINDOW_MS;
  for (let slot = 0; slot < AUTH_SLOTS; slot++) {
    const key = `security/auth/${bucket}/${slot}`;
    const entry = await store.getWithMetadata(key, { type: 'json' });
    if (entry && (!entry.etag || !Number.isFinite(entry.data?.until))) throw new Error('Invalid authentication reservation');
    if (entry?.data.until > now) { retryAt = Math.min(retryAt, entry.data.until); continue; }
    const result = await store.setJSON(key, { until: now + AUTH_WINDOW_MS }, entry ? { onlyIfMatch: entry.etag } : { onlyIfNew: true });
    if (!result || (result.modified && !result.etag)) throw new Error('Unconfirmed authentication reservation');
    if (!result.modified) continue;
    // Release by version so a slow successful request cannot erase a newer lease.
    return { release: async () => {
      const released = await store.setJSON(key, { until: 0 }, { onlyIfMatch: result.etag });
      if (!released || (released.modified && !released.etag)) throw new Error('Unconfirmed authentication release');
    } };
  }
  return { retryAfter: Math.max(1, Math.ceil((retryAt - now) / 1000)) };
}

/** MAIL_TRUSTED_PROXIES for a self-hosted server: the reverse proxy's addresses or CIDR ranges, as the server sees
 * them, separated by commas. Anything else throws, so a typo stops startup instead of trusting the wrong hop.
 */
export function trustedProxies(value) {
  const list = new BlockList();
  for (const entry of value.split(',').map((v) => v.trim())) {
    const [address, bits, extra] = entry.split('/');
    const family = isIP(address);
    if (!family || extra !== undefined || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) <= (family === 4 ? 32 : 128)))) {
      throw new Error('MAIL_TRUSTED_PROXIES must list IP addresses or CIDR ranges, separated by commas.');
    }
    if (bits !== undefined && Number(bits) === 0) throw new Error('MAIL_TRUSTED_PROXIES must not use a /0 range: it would trust every address.');
    if (bits === undefined) list.addAddress(address, 'ipv' + family); else list.addSubnet(address, Number(bits), 'ipv' + family);
  }
  return list;
}

const unmapped = (ip = '') => /^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(ip) ? ip.slice(7) : ip;
/** Without trusted proxies the socket peer is the client. Otherwise X-Forwarded-For is read from the right while each
 * hop is a listed proxy; the first other address is the client. What a client sends itself stays on the left.
 */
export function clientAddress(peer, forwardedFor, proxies) {
  if (!proxies) return peer;
  const hops = forwardedFor ? forwardedFor.split(',') : [];
  let ip = unmapped(peer);
  while (hops.length && isIP(ip) && proxies.check(ip, 'ipv' + isIP(ip))) ip = unmapped(hops.pop().trim());
  return ip;
}

export const noStore = { 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
export const json = (body, status = 200) => Response.json(body, { status, headers: noStore });

// Keep the schema closed: never accept request URLs, exception messages or mail data.
const events = new Set(['auth_rejected', 'auth_throttled', 'previous_credential_used', 'delivery_accepted', 'message_deleted', 'storage_unavailable', 'inbox_full',
  'signin_succeeded', 'signin_denied', 'signout', 'access_denied', 'mail_sent', 'send_failed', 'send_unknown', 'send_limited']);
const reasons = new Set(['not_configured', 'no_transaction', 'idp_error', 'callback_invalid', 'token_rejected', 'id_token_invalid',
  'idp_unavailable', 'email_unverified', 'no_role', 'role', 'origin', 'session']);
/** Identity events may add a pseudonymous actor (16 hex), a role and a reason code. Anything else is dropped. */
export function auditEvent(sink, event, surface, now = Date.now(), { actor, role, reason } = {}) {
  if (!events.has(event) || !['reader', 'inbound'].includes(surface)) return;
  const entry = { schema: 'evolve-inbox.audit.v1', at: new Date(now).toISOString(), event, surface };
  if (typeof actor === 'string' && /^[0-9a-f]{16}$/.test(actor)) entry.actor = actor;
  if (role === 'reader' || role === 'admin') entry.role = role;
  if (reasons.has(reason)) entry.reason = reason;
  try { sink(entry); }
  catch { /* Telemetry must not change delivery or authentication outcomes. */ }
}
