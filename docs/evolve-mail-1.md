# evolve-mail/1: one reader for any inbox

`evolve-mail/1` is the HTTP contract between an inbox and its reader. This inbox implements it. Any other server that
passes the [conformance checks](#conformance) works with the same reader, such as a future Rust node. Each inbox is
still its own deployment on its own domain: the reader stores nothing on a server and shares nothing between inboxes.

## The reader

`npm run build` writes a static reader to `public/reader/` (`index.html`, `reader.js` and the shared
`../assets/inbox.css`), which a Netlify deployment of this repository also serves at `/reader/`. It is the same page
script as `/mail`, in a mode that opens an inbox by its address:

1. Host `public/reader/` on any HTTPS origin, for example `https://reader.example.com/reader/`, with the headers in
   `public/_headers` (see below).
2. On each inbox it should open, set `MAIL_READER_ORIGINS=https://reader.example.com` and redeploy.
3. Open the page, enter the inbox address (`https://mail.example.com`, or with `/mail` at the end) and the password.

The page asks `GET /mail/api/info` what the inbox speaks, and sends the password only to a server whose answer names
`evolve-mail/1`. Then it uses the API below. It keeps the inbox address in `sessionStorage` for this tab, and the
password only in page memory: never in browser storage, URLs or cookies. Reloading or **Lock** drops the password. Its
requests carry the password in an `Authorization` header, never send cookies (`credentials: 'omit'`) and never follow
redirects, so enter the inbox's final address. The Resend key for sending works as on `/mail`: page memory only.

The page sets its own Content-Security-Policy: scripts only from its own origin, and connections to any `https:` origin
(plus `http://localhost` and `http://127.0.0.1` for development, the only `http` addresses it accepts), because it
cannot know your inbox in advance. It requires Trusted Types with the one `mail-frame` policy, as on `/mail`. HTML mail
opens in a sandboxed frame without scripts or remote images, as on `/mail`.

A page cannot stop other sites framing it from a meta tag, so the host must send headers. The build writes them to
`public/_headers`, which Netlify applies: the same policy plus `frame-ancestors 'none'`, and `X-Frame-Options: DENY`.
On any other host, send those two headers for the reader, or another site could frame it and trick clicks such as
Delete or Send.

Honest limit: whoever serves the reader page can change it and see the password and the Resend key typed into it.
List only origins you control or trust. Every inbox also keeps serving its own reader at `/mail`, which needs no
`MAIL_READER_ORIGINS` at all. Signed, pinned reader releases are a planned follow-up.

### An inbox on its own mail subdomain

Set `MAIL_SITE_URL` to the inbox origin and list the reader origin separately. Origins compare exactly (scheme, host
and port), so `https://www.example.com` does not cover `https://mail.example.com` or any other subdomain:

```
MAIL_SITE_URL=https://mail.example.com
MAIL_READER_ORIGINS=https://www.example.com
```

`/mail` on `https://mail.example.com` works as before, with no cross-origin headers. A reader on
`https://www.example.com` can open the inbox. Pages elsewhere can read only the public discovery answer.

## MAIL_READER_ORIGINS

Empty, the default, keeps today's behaviour for everything except discovery: no API answer carries cross-origin
headers, so only pages on the inbox's own origin can read them. The one exception is the public discovery answer,
`GET /mail/api/info`, which any page may read (`Access-Control-Allow-Origin: *`); it names no mail, address or setting.
Otherwise the setting is a list of exact origins, separated by commas or spaces: `https://` origins, or `http://` on
`localhost`, `127.0.0.1` or `[::1]` for development, with no path, query or wildcard. A trailing slash and letter case
do not matter. If any entry is not such an origin, the whole list is off and the function logs that once.

For a listed origin, API answers carry `Access-Control-Allow-Origin` with that origin and `Vary: Origin`. They never
carry `Access-Control-Allow-Credentials`. Preflight requests get `GET, POST, DELETE` with the `Authorization` and
`Content-Type` headers. A request from a listed origin without an `Authorization` header gets 401 before any cookie is
read, so a provider session cookie never works across origins. A listed origin can do everything its password allows,
including delete and, with sending on, send. Apart from discovery, requests from unlisted origins are handled exactly
as before.

## The contract

Paths stay where they are, so existing inboxes need no migration.

- **Discovery.** `GET /mail/api/info` without authentication returns
  `{"api":"evolve-mail/1","software":"evolve-inbox","version":"0.4.0","features":[...]}`. Features here: `cursor`,
  `sent`, `send` (when `MAIL_SEND_FROM` is valid), `oidc` (when provider sign-in is on) and `password` (when the shared
  password is on). Any page may read this answer: it names no mail, address or setting. It is required: the reader
  sends a password only to a server whose answer names `evolve-mail/1`.
- **Reading.** `GET /mail/api/messages` returns the list, newest first. With `?limit=` (1 to 500, default 100) and
  optionally `?before=<next>` (feature `cursor`) it returns `{"messages":[...],"next":"..."}`. `next` is null on the
  last page. A cursor names the last message of a page by time and ID, so mail deleted between pages skips nothing.
  Also `GET /mail/api/messages/<id>`, `DELETE /mail/api/messages/<id>`, `GET /mail/api/session` and
  `GET /mail/api/status`.
- **Sender fields.** A message carries `auth: {spf, dkim, dmarc, signed?}`, the results the forwarding provider
  reported. `signed` is `true` only when the inbox checked the delivery's webhook signature (`MAIL_HOOK_SIGNING_KEY`);
  otherwise it is absent and anyone holding the hook URL could have written the results. A full message also carries
  `addresses: {from, to, cc, replyTo}`, arrays of the addresses the provider parsed (never display names), and
  `dmarcDomain`, the lowercased domain the DMARC result applies to (the organizational domain of the From header). The
  reader says "Sender check passed" only when `signed` is `true`, `dmarc` is `pass`, `addresses.from` holds exactly one
  address and its domain is `dmarcDomain` or ends with `.` plus `dmarcDomain`. A server that leaves these fields out
  gets "Sender not confirmed".
- **Sending** (feature `send`). `POST /mail/api/send` with JSON `{to, cc, subject, text, inReplyTo, key, review?,
  credentials: {resend: "re_..."}}`. `key` is the client's idempotency key, and `review: true` returns the normalized
  draft without sending. `GET /mail/api/sent` and `GET /mail/api/sent/<id>` read the records. Outcomes are `sent`,
  `failed` and `unknown`, and the inbox never retries a recorded result by itself. See [sending](setup.md#send-mail-optional).
- **Authentication.** `Authorization: Bearer <password>` in each request. On the inbox's own origin only, a provider
  session cookie also works. A device-signed session is planned for the node (design N2), and the reader keeps one
  place where requests are signed in, so both can fit.
- **Errors.** JSON `{"error": "..."}` with the HTTP status, `Cache-Control: no-store` on every API answer, and
  `Retry-After` on 429 and on storage 503s. The reader shows mail text as text, and HTML only in a sandboxed frame.
- **Encrypted mail** (feature `e2e`, design N4, not built): message bodies would come back as envelopes that the
  reader decrypts on the device.

## Conformance

`test/conformance/evolve-mail-1.mjs` checks the contract over HTTP only, so it can check any server. `npm test` runs
it against this inbox twice, with sending off and with sending on behind `MAIL_SITE_URL`. To check a running inbox:

```
MAIL_CONFORMANCE_URL=https://mail.example.com MAIL_CONFORMANCE_PASSWORD=... npm run conformance
```

Settings come from the environment, never from arguments. Without `MAIL_CONFORMANCE_HOOK_SECRET` the checks only read.
With it, they deliver three fictional messages, page through them and delete them again. Set
`MAIL_CONFORMANCE_READER_ORIGIN` to a listed origin to check the cross-origin answers. No check sends mail: send checks
use review, or requests the inbox must refuse before it calls a provider. The wrong-password checks leave
`auth_rejected` audit events.

## Transport and storage today

The reader and the inbox rely on TLS for transport. Where both the browser and the host offer it, TLS 1.3 uses the
hybrid post-quantum key exchange X25519MLKEM768 (Chrome has offered it by default since version 131; whether your host
accepts it is up to the host). Mail at rest is still plaintext in the inbox's own storage until encrypted inbound mail (design N4)
ships, and the mail provider and the path between mail servers see it before that in any case.
