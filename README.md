# Evolve Inbox

Receive email at your own domain without running a mail server. Forward Email turns each message into a webhook; one Netlify Function stores it and serves a password-protected reader at `/mail`, with SPF, DKIM and DMARC results, sandboxed HTML and attachments.

[Try the read-only demo](https://www.evolvetech.dev/play/evolve-inbox/) · [Deploy your own](#deploy-your-own-inbox) · [Self-host with Docker](#self-host-with-docker-compose-and-postgresql) · [Security case study](docs/security.md) · [Project page](https://www.evolvetech.dev/projects/evolve-inbox/)

[![Test inbox](https://github.com/anthony-firn/evolve-inbox/actions/workflows/ci.yml/badge.svg)](https://github.com/anthony-firn/evolve-inbox/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/anthony-firn/evolve-inbox)](https://github.com/anthony-firn/evolve-inbox/releases)

<img src="docs/demo.jpg" width="760" alt="The inbox reader with three fictional messages, SPF, DKIM and DMARC results, and an attachment">

```sh
git clone https://github.com/anthony-firn/evolve-inbox.git && cd evolve-inbox
npm ci && npm run preview        # demo reader at http://localhost:4194/ (Node 22+)
node tools/inbox.mjs --demo list # the JSON CLI on fictional mail, no server
```

```text
                   POST /mail/hook/<secret>                    Netlify Blobs (default)
Forward Email  -------------------------------->  handler  -->  or PostgreSQL (self-hosted)
(retries until it gets a 200)                  src/inbox.mjs                |
                                                                            v
                                         reader at /mail, REST API, typed client, CLI
```

- **Webhook secret check.** The hook URL carries `MAIL_HOOK_SECRET`, compared in constant time and kept separate from the reader password. Staged rotation accepts the previous value for a short, explicit window.
- **Idempotent storage.** A retried delivery with the same Message-ID, content and recipients is stored once (mail without a Message-ID cannot be deduplicated). Index updates use conditional writes with bounded retries, and a storage failure returns 503 with `Retry-After` so the provider retries. See [each step and its test](#how-a-delivery-is-stored-once).
- **Typed client.** A dependency-free Fetch client with TypeScript declarations, cancellation and typed errors, plus a CLI with JSON output. See [programmatic access](docs/client.md).
- **Optional PostgreSQL.** A self-hosted Node.js server stores each message in one atomic row, with primary-key duplicate protection. [Docker Compose](#self-host-with-docker-compose-and-postgresql) runs it with PostgreSQL 17. See [docs/postgres.md](docs/postgres.md).

Receiving works out of the box. [Sending](#send-mail-optional) is optional and off by default: plain text through your own Resend account, reviewed before every send. SMTP submission, IMAP and POP3 are not implemented. One owner and one shared password, unless you turn on [identity provider sign-in](#sign-in-with-your-identity-provider-optional).

Every inbox is its own node: your Netlify site, or your own Docker and PostgreSQL server, on your own domain. The project runs no shared service. It never stores anyone else's mail, and sending uses each person's own provider key.

This is the inbox built for EvolveTech, extracted into a deployable Apache 2.0 project. The demo uses three fictional messages and reserved example domains. It is read only and makes no mailbox API requests. The live EvolveTech mailbox requires its own password.

[![Deploy to Netlify](https://www.netlify.com/img/deploy/button.svg)](https://app.netlify.com/start/deploy?repository=https://github.com/anthony-firn/evolve-inbox)

## How a delivery is stored once

Forward Email posts each parsed message to `/mail/hook/<secret>` and keeps retrying until it gets a 200. A retry must never create a second copy, and a 200 must never be sent for mail that was not saved. One handler does this for both storage backends:

1. **Authenticate.** The path segment after `/mail/hook/` must match `MAIL_HOOK_SECRET`. Both values are hashed and compared with `timingSafeEqual`. During a [staged rotation](docs/security.md#rotate-credentials) the previous secret also works, until an explicit deadline no more than 24 hours ahead. Anything else gets a 404 before the body is read. ([src/inbox.mjs](src/inbox.mjs#L58-L62), [src/security.mjs](src/security.mjs#L8-L23))
2. **Validate.** Only `application/json` is accepted. The body is read as a stream and cut off at 5 MB, even without a `Content-Length`. Text fields, recipients and attachments are type-checked. Failures return 415, 413 or 400 and store nothing. With `MAIL_HOOK_SIGNING_KEY` set, the body must also carry a valid `X-Webhook-Signature`, or it gets a 401. ([src/incoming.mjs](src/incoming.mjs#L27-L76))
3. **Derive the delivery ID.** It is the first 128 bits of a SHA-256 hash of the Message-ID, the sorted recipients and the content: date, addresses, subject, bodies and attachments. Receipt time and SPF, DKIM and DMARC results are left out, because they can change between retries. The same Message-ID sent to another recipient, or with another body, gets its own ID. ([src/incoming.mjs](src/incoming.mjs#L77-L82))
4. **Write once.** With Netlify Blobs, `msg/<id>` is written only if it does not exist yet; if it does, the stored copy wins. The inbox index is then updated by compare-and-swap on its ETag, with up to 16 attempts and jittered backoff, and left alone if the ID is already listed. With PostgreSQL, one `INSERT … ON CONFLICT (id) DO NOTHING` writes the message and its listing fields as one row. ([src/inbox.mjs](src/inbox.mjs#L25-L46), [src/mail-store.mjs](src/mail-store.mjs#L5-L23), [src/postgres-store.mjs](src/postgres-store.mjs#L4-L6))
5. **Acknowledge.** The handler returns 200 only after storage confirms the write. Any storage error returns 503 with `Retry-After: 5`. The provider's retry then goes through step 4 again, which also finishes a Blobs write that stopped halfway. ([src/inbox.mjs](src/inbox.mjs#L63-L77))

| Behavior | Test |
| --- | --- |
| A wrong secret, a GET, or no configured secret gets a 404, and nothing is stored | [`test/inbox.test.mjs`](test/inbox.test.mjs): "only the configured webhook accepts inbound mail", "a missing configuration never authorizes empty credentials or a webhook" |
| A previous secret works only before its deadline, and never if it equals the other role's credential | [`test/security.test.mjs`](test/security.test.mjs): "previous credentials require an explicit bounded deadline…", "reader and inbound accept previous secrets only during rotation…" |
| Eight simultaneous copies of one delivery leave one message with the first receipt time, even when a later retry reports a different SPF result | "simultaneous webhook retries are idempotent and retain the first receipt" |
| The same Message-ID with different recipients or a different body stays separate | "reused Message-IDs with different recipients or content remain distinct" |
| 24 deliveries racing a deletion lose no message and do not bring the deleted one back | "simultaneous deliveries and deletion preserve unrelated inbox entries" |
| A failed index write returns 503 with `Retry-After` and no internal detail; the retry repairs it | "a retried delivery repairs an interrupted index write" |
| An unconfirmed write or a failed read returns 503; an index without a version is never overwritten | "unconfirmed conditional writes and storage read failures return retryable errors", "an index without a storage version is never overwritten unconditionally" |
| Malformed, non-JSON and oversized bodies are refused, and nothing is stored | "malformed and oversized webhook payloads are rejected without storing messages" |
| With `MAIL_MAX_MESSAGES` set, a full inbox answers new mail with a 507 and stores nothing; a retry of stored mail still gets a 200 | "MAIL_MAX_MESSAGES refuses new mail with a retryable 507 once the inbox is full" |
| With `MAIL_HOOK_SIGNING_KEY` set, a missing or wrong signature gets a 401 and nothing is stored | "with MAIL_HOOK_SIGNING_KEY set, only deliveries signed like Forward Email are stored" |
| On PostgreSQL 17, 40 concurrent inserts and 30 concurrent duplicate retries leave 41 rows, with the first receipt time kept. A connection killed before `COMMIT` leaves no partial import | [`test/postgres.integration.mjs`](test/postgres.integration.mjs), CI job `postgres` |
| The Docker Compose server, over HTTP: a wrong secret gets a 404, and six copies of one delivery (five at once, one later) are stored once and then deleted. CI restarts it twice to show the settings arrive: during a staged rotation, copies sent through the old and the new hook secret are stored once; after the deadline the old secret gets a 404; with `MAIL_PASSWORD_LOGIN=off` the shared password gets a 401. The inbox's database role is not a superuser and cannot change the schema | [`test/compose.smoke.mjs`](test/compose.smoke.mjs), CI job `compose`; [`test/compose-settings.test.mjs`](test/compose-settings.test.mjs) checks that `compose.yml` passes every setting the code reads |

What it does not do by default: the hook is authenticated by a secret in its URL, not by a signature over the body. Anyone who has the URL can post to it, so keep it private like a password and rotate it if it leaks. On paid plans Forward Email also signs each delivery: `X-Webhook-Signature` is the hex HMAC-SHA256 of the exact JSON body, keyed with the domain's webhook signature verification key. Set that key as `MAIL_HOOK_SIGNING_KEY` and the hook also requires a valid signature ([setup](docs/setup.md#4-configure-forward-email)). Only then can a DMARC pass show green: results in unsigned deliveries are labelled "reported, unsigned", and `npm run doctor` warns while the key is unset. Mail and Sent records stored before this version carry no signature mark, so they show as unsigned even if the key was already set. A missing or wrong signature gets a 401; forward Email answers the sending server with a temporary 421, so the sender's server retries; Forward Email gives up after 5 days, and a sender that gives up sooner bounces sooner. The signature has no timestamp, so a captured delivery can still be posted again. Mail without a Message-ID gets a random ID, so a retry of it is stored twice. A retry that arrives after you delete a message stores it again.

## What it does

- Receives mail for individual aliases or a whole domain through Forward Email webhooks.
- Shows HTML mail in a sandboxed frame, with a plain-text view and downloadable attachments.
- Displays the SPF, DKIM and DMARC results reported by the forwarding provider. Only a DMARC pass is green: SPF and DKIM can pass for a domain other than the From address.
- Uses a responsive reader with light and dark themes, refresh and message deletion.
- Searches subjects, senders, recipients and previews, with a filter for attachments.
- Generates private setup files and checks DNS, API authentication and deployed storage.
- Preserves concurrent inbox updates and deduplicates retries that have a matching Message-ID, content and recipients.
- Keeps the inbox password in the browser tab's session storage, with a Lock button to clear it.
- Optionally signs people in through your identity provider (OpenID Connect), with reader and admin roles from their groups. Off by default.
- Optionally sends plain-text mail and replies with your own Resend API key, with a review step, a daily limit, a Sent list and reply threading. Off by default.
- Optionally opens from one static reader page that connects to any inbox by address, over the `evolve-mail/1` contract, with conformance checks any server can run. Off by default: see [docs/evolve-mail-1.md](docs/evolve-mail-1.md).

## Try it locally

Use Node 22 or later:

```sh
npm ci
npm test
npm run build
npm run preview
```

Open `http://localhost:4194/`. This runs only the public demonstration. It neither receives mail nor connects to production storage.

The `createInbox` factory accepts storage and settings functions; the tests run the complete webhook and authenticated API against an in-memory store.

For the browser checks, run `npx playwright install chromium` once, then `npm run test:e2e`. They exercise the reader, attachments, mobile layout, read-only demo controls and isolation of untrusted HTML. An installed Chrome can be used with `PLAYWRIGHT_CHANNEL=chrome npm run test:e2e` instead.

## Deploy your own inbox

Fork the repository and connect it to Netlify, then run this in your local clone with your own domain and production site URL:

```sh
npm ci
npm run setup -- --domain example.com --site https://your-inbox.netlify.app --label "My Inbox"
```

The setup command generates independent secrets and creates private `.env` and `.mail-setup.md` files with your exact forwarding instructions. It does not print secrets, overwrite existing settings or change DNS. The default alias is `hello`; use `--alias support` for another address or explicitly choose `--alias '*'` for a catch-all.

1. Import `.env` into Netlify's private environment settings with Functions scope and production context, then redeploy.
2. Follow `.mail-setup.md` to configure a private Forward Email alias or encrypt the complete DNS forwarding rule before publishing it. Review existing mail routing before changing MX records.
3. Open `https://YOUR-SITE.netlify.app/mail` and unlock with `MAIL_PASSWORD` from `.env`. The root page `/` remains the fictional demo.
4. Run `npm run doctor` to check DNS, password protection and authenticated storage access. Then send a real message from another account to verify delivery, content and attachments.

See the [complete setup guide](docs/setup.md) for settings, DNS records, troubleshooting, outbound mail and upgrading an existing installation. Both generated files contain private settings and are ignored by Git; keep them private. The doctor is read only and does not verify SMTP delivery.

[Forward Email's webhook reference](https://forwardemail.net/en/faq#do-you-support-webhooks) describes the parsed JSON payload. [Netlify's Blobs documentation](https://docs.netlify.com/build/data-and-storage/netlify-blobs/) describes the site-wide storage used here. The project does not provision a domain, forwarding subscription or paid hosting. Provider usage limits and pricing still apply.

## Storage and access

Mail is kept in the site-wide `mail` store, with one `msg/<id>` object per message and an `index` object for the inbox list. Site-wide storage survives deployments. The list shows the newest 2,000 messages; older message objects are not automatically deleted. To cap storage, set `MAIL_MAX_MESSAGES` (1 to 2,000): once the list holds that many messages, new mail gets a 507 and is not stored, and nothing is pushed out of the list. After a 507 Forward Email answers the sending server with a temporary 421, so the sender's server retries; Forward Email gives up after 5 days, and a sender that gives up sooner bounces sooner. Set it only if something alerts you when the inbox fills (for example on the `inbox_full` audit event), because a full inbox defers and then bounces all new mail. With at most 5 MB a message, the cap also bounds storage. Simultaneous deliveries can pass it by a few. Each list entry keeps the first 200 characters of the sender, recipients and subject on one line (140 of the text), so a few messages with huge headers cannot break the list; opening the message shows the full values. List entries saved by earlier versions keep their original length.

The reader and message API use `MAIL_PASSWORD`. Webhook delivery uses the independent `MAIL_HOOK_SECRET` in its URL. There are no credentials embedded in the reader page or demo. HTML mail is sandboxed and receives a policy that blocks scripts and remote images. The page also sends `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and a restrictive Content Security Policy. Parsed webhook JSON is limited to 5,000,000 bytes; hosting limits also apply.

Index updates use conditional writes with bounded retries, and storage failures return HTTP 503 so the forwarding provider can retry. Retries with the same Message-ID, content and recipients reuse the original message and receipt time. Messages without a Message-ID cannot be reliably deduplicated. Existing storage remains readable without migration; writes to multiple objects are not a transaction.

This is a small inbox. By default it has one shared password, no second factor and no account system. [Identity provider sign-in](#sign-in-with-your-identity-provider-optional) adds per-person accounts, MFA from your provider and roles. [Sending](#send-mail-optional) is off by default. There is no automated retention. Shared authentication reservations limit repeated reader guesses; bucket collisions, NAT and a shared IPv6 /48 can temporarily affect legitimate users. Search covers the loaded metadata, not full message bodies. Messages are not end-to-end encrypted: the forwarding provider and the hosting account can access them. Attachments are downloadable files, not malware-scanned by this app. It is not a replacement for a full mail platform.

## Sign in with your identity provider (optional)

Teams can sign in through Okta, Microsoft Entra ID, Google, Keycloak or any other OpenID Connect provider instead of sharing the password. Sign-in uses the authorization code flow with PKCE, and ID tokens are verified against the provider's published keys. Sessions live on the server and the browser holds only an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Each person gets the `reader` or `admin` role from a group claim. Sign-ins, sign-outs and refusals become audit events with a pseudonymous ID.

Nothing changes until you set `MAIL_OIDC_ENABLED=true`. Register a web application at your provider with the redirect URI `https://YOUR-SITE/mail/auth/callback`, then set these private settings and redeploy:

| Setting | Example or default |
| --- | --- |
| `MAIL_OIDC_ENABLED` | `true` |
| `MAIL_SITE_URL` | `https://your-inbox.netlify.app` (the inbox's own origin) |
| `MAIL_OIDC_ISSUER` | `https://your-org.okta.com/oauth2/default` |
| `MAIL_OIDC_CLIENT_ID` | from your provider |
| `MAIL_OIDC_CLIENT_SECRET` | optional; without it the inbox is a public client protected by PKCE |
| `MAIL_OIDC_ROLES` | `{"admin":["inbox-admins"],"reader":["inbox-readers"]}` |
| `MAIL_OIDC_ROLE_CLAIM` | default `groups`; also `roles`, `email` or `sub` only |
| `MAIL_OIDC_SCOPES` | default `openid email profile`; add `groups` if your provider needs it |
| `MAIL_OIDC_SESSION_HOURS` | default `8` (1 to 24) |
| `MAIL_OIDC_SESSION_EPOCH` | optional; change it to end every session at once |
| `MAIL_PASSWORD_LOGIN` | default `on`; set `off` once provider sign-in works (only `on` keeps the password) |

Readers can list and read mail. Admins can also delete messages and see setup status. While password sign-in is on, the shared password acts as an admin. The CLI and the doctor's authenticated check need the password, so they stop working when it is off. Serve the inbox from an origin that hosts nothing else.

Try it without any provider account: `npm run dev:oidc` starts the inbox with fictional mail and a mock provider on localhost. See the [design, threat model and provider notes](docs/auth-oidc.md).

## Send mail (optional)

Nothing changes until you set `MAIL_SEND_FROM` to this inbox's own address and redeploy. Admins then see **Compose**, **Reply** and **Sent**. Sending uses your own [Resend](https://resend.com) account: you paste a Resend API key in the reader when you send, and the inbox never holds one.

| Setting | Example or default |
| --- | --- |
| `MAIL_SEND_FROM` | `Your Name <hello@example.com>`. Turns sending on. Use an address this inbox receives, on a domain verified in your Resend account. With `MAIL_DOMAIN` set, it must be on that domain |
| `MAIL_SEND_DAILY_LIMIT` | default `20` (1 to 500) send attempts in any 24 hours, refused ones included |
| `MAIL_SEND_COPY_SELF` | default `on`; `off` stops the Bcc copy to your own address, so Sent cannot learn the delivered Message-ID |

1. **Review.** Compose or Reply, then choose **Review**. The server checks the message and shows exactly what it will send: From, To, Cc, the Bcc copy, Subject and the text. Plain text only, at most 10 addresses in To and Cc together, no attachments, no scheduling.
2. **Send with your key.** Create a sending-only key restricted to your domain at resend.com/api-keys and paste it. The reader keeps it only in the page's memory while the page is open, never in browser storage; reloading, **Lock** or **Forget key** drops it. The key travels to your own inbox over HTTPS with each send, is used for that one request to Resend, and is never stored, logged or returned; the record keeps only a one-way check of it, so a repeat can prove it carries the same key. Resend's API does not accept requests from web pages, which is why the inbox relays the call.
3. **Record.** Each attempt is saved under Sent before Resend is called. Its status is `sent`, `failed` (Resend refused it, so nothing was sent) or `unknown` (a timeout or a server error: it may have been sent, so it is never retried automatically). Pressing Send again for the same reviewed message returns the saved result without calling Resend; the inbox never repeats a recorded result, `unknown` included. If Resend answered but the result could not be saved, the record stays `pending` and the page stays on the review. Pressing Send again a minute later, with the same Resend key, repeats the request with the same Resend idempotency key and saves the answer. What stops a second send then is Resend's idempotency, which keeps the key for 24 hours; another Resend key is refused, because another account would not know the idempotency key. A pending record nobody repeats shows as `unknown` after 23 hours.
4. **Delivered Message-ID.** The delivery service can replace the Message-ID (Amazon SES, which Resend uses, does), so replies must reference the ID recipients saw. The Bcc copy to your own address comes back through the webhook with that ID. A copy updates its Sent record and stays out of the inbox only when the forwarding provider parsed exactly one From address and it is yours (display names are never read, and addresses compare as plain ASCII), its DMARC result is a pass for your own domain, and it matches an unclaimed send from the last hour (same subject, parsed To and Cc, and text). With `MAIL_HOOK_SIGNING_KEY` set, only a signed copy counts. Without it a copy still records the delivered Message-ID but changes nothing else, because anyone with the hook URL could have posted it: the status stays as Resend left it (green only if Resend confirmed the send), the record notes `confirmedBy: "unsigned-copy"`, and Sent shows "unsigned copy received" with the ID marked "(unsigned)". Anything else is ordinary mail, including mail stored before this version.
5. **Threading.** A reply sets In-Reply-To and References from the stored message, goes to the parsed Reply-To address (or the parsed From address, never text from a display name), and gets one `Re:`. Messages stored before this version have no parsed addresses, so their reply starts with an empty To. A follow-up to your own sent mail uses the delivered Message-ID when it is known and references both IDs.

Only admins can send; the shared password counts as an admin. A stolen inbox password or session alone cannot send: the Resend key is needed too. Send requests must be JSON and come from the inbox page (`Sec-Fetch-Site` and `Origin` are checked), or from a script that holds the password. With `MAIL_SITE_URL` set, only that origin can send; set it to the public origin when the inbox runs behind a proxy that rewrites the Host header. Header fields refuse line breaks and control characters. Setup steps are in [docs/setup.md](docs/setup.md#send-mail-optional).

## API

The reader contract, `evolve-mail/1`, is described with its conformance checks in [docs/evolve-mail-1.md](docs/evolve-mail-1.md).

| Endpoint | Authentication | Role | Purpose |
| --- | --- | --- | --- |
| `GET /mail` | None (no mail in the page) | | Inbox interface |
| `GET /mail/api/info` | None (no mail, addresses or settings) | | Discovery: `evolve-mail/1`, version and optional features |
| `GET /mail/api/messages` | `Authorization: Bearer MAIL_PASSWORD`, or a provider session cookie | reader | Message metadata; with `?limit=` and `?before=`, one page and the `next` cursor |
| `GET /mail/api/messages/<id>` | Same | reader | Message body and attachments |
| `GET /mail/api/session` | Same | reader | Who is signed in, their role and audit ID |
| `GET /mail/api/status` | Same | admin | Storage access, inbound configuration and latest receipt |
| `DELETE /mail/api/messages/<id>` | Same | admin | Delete one message |
| `GET /mail/api/sent` | Same | reader | Sending settings and the Sent list |
| `GET /mail/api/sent/<id>` | Same | reader | One sent message with its headers and text |
| `POST /mail/api/send` | Same, from the inbox page | admin | Review (`"review": true`) or send plain text with your own provider key in `credentials.resend` |
| `GET /mail/auth/login`, `GET /mail/auth/callback`, `POST /mail/auth/logout` | Provider sign-in, only when enabled | | Start sign-in, finish it, sign out |
| `POST /mail/hook/<secret>` | Webhook secret | | Receive a parsed Forward Email message |

The shared password holds the admin role. A missing role returns 403. Pages on origins listed in `MAIL_READER_ORIGINS` may call the API with the password, never with a session cookie ([details](docs/evolve-mail-1.md#mail_reader_origins)).

## Typed client and CLI

[Install the client and try the read-only CLI](https://www.evolvetech.dev/developers/inbox/) with fictional mail and no account. `node tools/inbox.mjs --demo list` works from a checkout without contacting a server. `npm run sdk:pack` builds a dependency-free, npm-compatible tarball from an explicit source allowlist. See [the package guide](docs/sdk-readme.md) for TypeScript imports, cancellation, typed errors and live deployment settings.

## Self-host with Docker Compose and PostgreSQL

For a self-hosted Node.js inbox, an optional PostgreSQL adapter stores each message and its listing fields in one atomic row, with primary-key duplicate protection, versioned authentication reservations and transactional import. The existing Netlify Blobs deployment is unchanged. See [setup, schema, backup/restore, tests and limits](docs/postgres.md). This backend is locally tested against PostgreSQL 17; it is not the live EvolveTech mailbox.

`compose.yml` builds the Node.js server, starts PostgreSQL 17, applies the schema in a one-off step, creates the inbox's own database role in another, and serves the inbox on `127.0.0.1:4195` only. Secrets come from a private `.env` file, which Git ignores. The first command creates one with random values unless you already have one; if you do, add `POSTGRES_PASSWORD` and `POSTGRES_APP_PASSWORD` lines to it. Use two different hex or other URL-safe values, because each password goes into a database URL unencoded.

```sh
(umask 077; test -e .env || printf 'MAIL_PASSWORD=%s\nMAIL_HOOK_SECRET=%s\nPOSTGRES_PASSWORD=%s\nPOSTGRES_APP_PASSWORD=%s\n' \
  "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .env)
docker compose up -d --build --wait
node --env-file=.env test/compose.smoke.mjs  # optional: one fictional delivery sent 6 times, stored once, then deleted
```

Open `http://localhost:4195/mail` and unlock it with `MAIL_PASSWORD` from `.env`. Before you point Forward Email at it, put it behind a reverse proxy that provides HTTPS and request limits, then forward parsed JSON to `/mail/hook/<MAIL_HOOK_SECRET>`. Every client reaches the server through the proxy and Docker's port mapping, so by default they share one budget for failed reader sign-ins; `MAIL_TRUSTED_PROXIES` gives each client its own ([how, and the risk of setting it wrongly](docs/postgres.md#run)). Compose passes every setting the inbox reads from `.env`, including staged rotation, `MAIL_PASSWORD_LOGIN` and identity provider sign-in; run `docker compose up -d` again after you change one. The schema is created by `POSTGRES_USER`, which the official PostgreSQL image makes a superuser. The inbox itself connects as `inbox_app`, which [db/compose-role.sql](db/compose-role.sql) limits to reading and changing the inbox's two tables: a bug or a compromised dependency in the inbox can still reach the mail, but not superuser powers such as running programs in the database container. An installation from before this change needs the `POSTGRES_APP_PASSWORD` line in `.env` (until it is there, `docker compose up` stops with an error); `docker compose up -d` then creates the role and moves the inbox to it. `docker compose down` stops the inbox and keeps the mail volume; `docker compose down -v` deletes the mail.

## Reliability and developer access (0.2)

Reader authentication uses bounded reservations in shared storage, including across function instances. Previous reader and webhook credentials can be accepted during an explicit short rotation window. Structured audit events omit message data and credentials. Existing mail keys and current settings remain compatible.

The Fetch client has TypeScript declarations, cancellation, typed errors and no automatic retries. Setup, doctor and staged rotation support JSON output. See the [client quickstart](docs/client.md) and [security case study](docs/security.md) for architecture, failure behavior, test evidence and operational limits. Run `npm test`, `npm run typecheck` and `npm run test:e2e` to check a release.

## Source

`src/inbox.mjs` contains the handler and shared reader; `src/incoming.mjs` validates deliveries, `src/outgoing.mjs` handles optional sending and `src/mail-store.mjs` handles conditional storage updates. `netlify/functions/mail.mjs` wires it into Netlify. `tools/setup.mjs` and `tools/doctor.mjs` provide setup and diagnostics. `tools/serve-postgres.mjs` is the self-hosted server; `Dockerfile` and `compose.yml` package it. `demo/messages.mjs` contains only fictional fixtures. `tools/build-demo.mjs` builds the static demo from the same reader, extracting CSS and JavaScript into separate files for a strict host policy.

EvolveTech's live function is in the [website repository](https://github.com/anthony-firn/evolvetech-site/blob/main/netlify/functions/mail.mjs) and runs a pinned copy of this package. This standalone repository contains no mailbox exports, account passwords, webhook secrets or production provider settings.

## License

Apache License 2.0. Copyright 2026 Anthony Firn.
