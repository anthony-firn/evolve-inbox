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

/** Whose failed-attempt budget a client address uses: an IPv4 address itself, or the /48 prefix of an IPv6 address.
 * Home connections usually get a /56 or /60 and many customers get a whole /48, which holds 65,536 /64s: keyed by
 * anything longer, one customer could rotate through enough keys to fill every bucket. An IPv4-mapped IPv6 address
 * counts as its IPv4 address. Anything that is not an IP address is 'unknown'.
 */
export function rateLimitKey(value) {
  const family = typeof value === 'string' ? isIP(value) : 0;
  if (family === 4) return value;
  if (family !== 6) return 'unknown';
  // isIP accepted it, so it has at most one '::', valid hex groups and at most a trailing dotted quad.
  let address = value.split('%')[0].toLowerCase();
  const quad = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(address);
  if (quad) address = address.slice(0, quad.index) + (quad[1] * 256 + +quad[2]).toString(16) + ':' + (quad[3] * 256 + +quad[4]).toString(16);
  const [head, tail] = address.split('::');
  const left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const words = (tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]).map((g) => parseInt(g, 16));
  if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) return [words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255].join('.');
  return words.slice(0, 3).map((w) => w.toString(16)).join(':') + '::/48';
}

/** Reserve before checking credentials. No counters or read-modify-write increments.
 * Fixed buckets bound storage; collisions, clients behind NAT and clients in one IPv6 /48 share a budget.
 * Only context.ip is trusted: Netlify's, or the self-hosted server's socket peer (clientAddress). Headers never
 * select a bucket here.
 */
export async function reserveAuthentication(store, context, secret, now = Date.now()) {
  const bucket = createHmac('sha256', secret || 'unconfigured').update(rateLimitKey(context?.ip)).digest().readUInt16BE(0) % AUTH_BUCKETS;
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

/**
 * MAIL_READER_ORIGINS: reader pages served from other origins that may call this inbox's API, with the password in each
 * request. Exact origins separated by commas or spaces: https, or http on a loopback host for development, with no path.
 * Returns null when any entry is not such an origin (a wildcard included), so a typo turns the list off instead of
 * widening it.
 */
export function readerOrigins(value) {
  const origins = [];
  for (const entry of String(value || '').split(/[\s,]+/).filter(Boolean)) {
    let url;
    try { url = new URL(entry); } catch { return null; }
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (!(url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) || url.username || url.password ||
        url.pathname !== '/' || url.search || url.hash || entry.includes('*')) return null;
    origins.push(url.origin);
  }
  return origins;
}

/** Whether a browser Origin is this inbox's own: MAIL_SITE_URL when set, else the request's origin or Host header. */
export function ownOrigin(req, origin, setting) {
  let configured = '';
  try { configured = new URL(setting('MAIL_SITE_URL')).origin; } catch { /* Unset: compare with the request only. */ }
  if (configured && configured !== 'null') return origin === configured;
  try { return origin === new URL(req.url).origin || new URL(origin).host === req.headers.get('host'); } catch { return false; }
}

export const noStore = { 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
export const json = (body, status = 200, headers = {}) => Response.json(body, { status, headers: { ...noStore, ...headers } });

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
