# Set up your own inbox

You need a domain whose DNS you control, a Netlify project connected to your fork, and Forward Email routing for the addresses you want to receive. Node 22 or later is required for the local tools. Provider plans and usage limits apply; this repository does not create accounts or buy services.

Mail follows this path:

```mermaid
flowchart LR
  Sender[Another email account] --> MX[Your domain's MX records]
  MX --> Forward[Forward Email alias]
  Forward --> Hook[Private webhook on Netlify]
  Hook --> Store[Netlify Blobs]
  Store --> Reader[Password protected reader at /mail]
```

## 1. Create your deployment

Fork the repository and connect your fork to a Netlify project, or use the [Deploy to Netlify button](https://app.netlify.com/start/deploy?repository=https://github.com/anthony-firn/evolve-inbox). The repository includes the build and function configuration. Keep the production site URL; a custom website domain is optional and can differ from the email domain.

The root page `/` is a fictional, read-only demo. Your actual inbox is at `/mail`. Uploading only the `public/` directory will not deploy the mail function.

## 2. Generate your private settings

In a local clone of your fork:

```sh
npm ci
npm run setup -- --domain example.com --site https://your-inbox.netlify.app --label "My Inbox"
```

Replace the example domain and site URL with yours. Running `npm run setup` in an interactive terminal also prompts for them. The command creates two files with owner-only permissions:

- `.env` contains independently generated reader and webhook secrets, the inbox label, domain and site URL.
- `.mail-setup.md` contains your exact webhook URL, forwarding rule, MX records and verification steps.

Both files are ignored by Git. Secrets are not printed to the terminal. Save your reader password in a password manager. The command refuses to overwrite existing files; edit existing settings intentionally rather than regenerating credentials on every run.

The default instructions route only `hello@example.com`. Choose another address with `--alias support`. To receive every address on the domain, explicitly use `--alias '*'`; catch-all routing also receives more unwanted mail.

For manual setup, copy `.env.example` to `.env` and generate each secret independently with a password manager or `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.

| Setting | Purpose | Required |
| --- | --- | --- |
| `MAIL_PASSWORD` | Password for the reader and authenticated API | Yes |
| `MAIL_HOOK_SECRET` | Separate secret in the inbound webhook URL | Yes |
| `MAIL_LABEL` | Inbox name in the reader | No; defaults to Evolve Inbox |
| `MAIL_DOMAIN` | Domain shown in setup guidance and checked by the doctor | For the doctor |
| `MAIL_SITE_URL` | The inbox's public HTTPS origin. The doctor checks it; identity provider sign-in and sending accept state-changing requests only from it | For the doctor, sign-in, and sending behind a proxy that rewrites the Host header |
| `MAIL_MAX_MESSAGES` | Flood cap: once the list holds this many messages (1 to 2,000), new mail gets a 507 until you delete some. Set it only if something alerts you when the inbox fills: a full inbox defers, then bounces, all new mail | No; off unless set |
| `MAIL_HOOK_SIGNING_KEY` | Forward Email's webhook signature verification key; deliveries must then carry a valid `X-Webhook-Signature` | No; off unless set |
| `MAIL_SEND_FROM` | Turns on [sending](#send-mail-optional) from this address, such as `My Name <hello@example.com>`. Each send uses the sender's own Resend API key, pasted in the reader | No; off unless set |
| `MAIL_SEND_DAILY_LIMIT` | Send attempts allowed in any 24 hours, 1 to 500 | No; defaults to 20 |
| `MAIL_SEND_COPY_SELF` | `on` sends a Bcc copy to `MAIL_SEND_FROM` so Sent records the delivered Message-ID; `off` stops it | No; defaults to on |
| `MAIL_READER_ORIGINS` | Exact origins of [reader pages hosted elsewhere](evolve-mail-1.md) that may open this inbox with its password, such as `https://reader.example.com`. Separate several with commas. Never the inbox's own origin, which needs nothing | No; empty keeps the API same-origin only, apart from the public discovery answer |

## 3. Add settings to Netlify and redeploy

Use Netlify's environment settings to import `.env`. Enable the **Functions** scope for the secrets, label and domain; plans that require all scopes can use all scopes. Set secrets in the **production** context. Review the import before saving. Restrict access to the hosting project because its members can access stored mail.

The [Netlify CLI](https://cli.netlify.com/commands/env/) can also import the file after you log in and link the correct project:

```sh
netlify link
netlify env:import .env
```

Review scopes and deploy contexts in the Netlify dashboard after importing, then redeploy. `.env` is not included in your Git-based deployment automatically. Open `/mail` and unlock with `MAIL_PASSWORD`. The authenticated **Setup status** button checks storage access and whether an independent inbound secret is configured.

Deploy previews should not receive production secrets. Netlify's site-wide `mail` store is shared across deployments of the same project, so use a separate Netlify project for development that needs storage. See [Netlify's storage documentation](https://docs.netlify.com/build/data-and-storage/netlify-blobs/).

## 4. Configure Forward Email

Add your email domain to Forward Email and verify it using its [setup instructions](https://forwardemail.net/en/faq). In its account dashboard, create a private alias with the webhook URL from `.mail-setup.md` as its destination. Keep `?raw=false` in the URL so the provider sends parsed content without a raw MIME copy. Keep attachments enabled.

If you configure aliases through DNS, use Forward Email's [TXT encryption tool](https://forwardemail.net/en/encrypt) to encrypt the **complete** forwarding rule from your private guide. Publish only the encrypted result as the root TXT record. A plaintext webhook URL reveals the delivery secret to anyone querying DNS. Never publish `MAIL_PASSWORD` in DNS.

Optional, on paid plans: copy the domain's Webhook Signature Payload Verification Key (My Account, Domains, Settings) into `MAIL_HOOK_SIGNING_KEY` and redeploy. The hook then also requires Forward Email's `X-Webhook-Signature`, the hex HMAC-SHA256 of the exact body, so the URL alone no longer lets anyone post mail or claim a DMARC pass. Only signed deliveries show a green DMARC badge; without the key the reader labels the results "reported, unsigned" and `npm run doctor` warns. Set it only after the dashboard shows a key: unsigned deliveries get a 401. If you rotate the key at Forward Email, update the setting promptly. After a 401 Forward Email answers the sending server with a temporary 421, so the sender's server retries; Forward Email gives up after 5 days, and a sender that gives up sooner bounces sooner. A key mix-up delays mail at first, but it bounces if not fixed in time.

For manual setup, the destination format is:

```text
https://YOUR-SITE.netlify.app/mail/hook/YOUR_MAIL_HOOK_SECRET?raw=false
```

Review existing aliases and MX records before moving a live domain. When ready, route inbound mail through both Forward Email MX hosts:

| Type | Host | Priority | Value |
| --- | --- | --- | --- |
| MX | @ | 10 | mx1.forwardemail.net |
| MX | @ | 10 | mx2.forwardemail.net |

Configure routing in the Forward Email dashboard or through an encrypted DNS rule, as appropriate for your plan. Follow the provider's domain-verification instructions. Do not remove or replace existing SPF, DKIM or DMARC records just to enable this receiving app. Sending mail has separate authentication requirements.

## 5. Check the deployment, then send real mail

```sh
npm run doctor
```

The doctor reads `.env` and checks:

- The domain, HTTPS site URL and independent local secrets.
- Both receiving MX hosts and any competing MX hosts.
- Root TXT records for plaintext webhook URLs or exposed inbox secrets, without printing their values.
- Rejection of unauthenticated API access.
- Authenticated storage reads, inbound-secret configuration, the deployed domain, message count and latest receipt time.

It exits with a nonzero code if a check fails. DNS failures, unreachable deployments and incorrect passwords include a next step. The command makes read-only requests, follows no redirects, and never posts a synthetic message. It cannot prove that an alias points to the correct webhook secret or that SMTP delivery works.

Send a real message from another account to your chosen alias. Check that it arrives in `/mail`, that its recipient is correct, and that you can read its text, formatted content and attachments. Run the doctor again to see the latest receipt. Sender badges report the provider's checks; they are not a guarantee that a message is safe.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `/` shows example messages | Open `/mail` for your private inbox. |
| `/mail` or `/mail/api/status` returns 404 | Deploy the repository with its function, rather than uploading only the static demo. |
| Password rejected | Check `MAIL_PASSWORD` in Netlify, its Functions scope and production context, then redeploy. |
| Setup status says inbound is not ready | Set `MAIL_HOOK_SECRET` to a different random value from `MAIL_PASSWORD` and redeploy. |
| Storage check returns 503 | Review the function deployment, Netlify Blobs access and hosting limits. Retry after resolving the storage failure. |
| No mail after the checks pass | Check the alias destination, exact webhook secret, MX propagation and Forward Email delivery errors; send from a separate account. |
| Webhook returns 400 or 415 | Use parsed JSON with `Content-Type: application/json` and `raw=false`; this app does not accept raw MIME. |
| Webhook returns 401 | `MAIL_HOOK_SIGNING_KEY` does not match the domain's current verification key at Forward Email, or the domain has none. Copy the key again or remove the setting, then redeploy. Deferred mail arrives when the sending servers retry, for up to 5 days. |
| Webhook returns 507 | The inbox holds `MAIL_MAX_MESSAGES` messages. Delete mail or raise the cap. Deferred mail arrives when the sending servers retry, for up to 5 days. |
| Webhook returns 413 | The entire JSON payload exceeds 5,000,000 bytes, including attachments. Byte-array JSON can be much larger than the original file. Hosting limits also apply. |
| Webhook returns 503 | Storage or index updates could not be confirmed. Keep provider retries enabled; retries with the same Message-ID and content reuse the stored message. |
| The any-inbox reader says the inbox must list its origin in `MAIL_READER_ORIGINS` | The inbox answered discovery but does not list the page's origin. Add exactly the origin the message names (scheme, host and port), then redeploy. |
| A webhook secret was published | Remove the public value, rotate `MAIL_HOOK_SECRET` in Netlify, redeploy, and update the private alias or encrypted rule. Rotate the reader password too if it was exposed. |

## Send mail (optional)

Sending is off until `MAIL_SEND_FROM` is set. It sends plain text through your own [Resend](https://resend.com) account. The inbox never stores a provider key: whoever sends pastes their own Resend API key in the reader, and the inbox uses it for that one request. Each inbox is its own deployment on its own domain; nothing is shared with other people's inboxes.

1. In Resend, add and verify the domain of the address you will send from, following Resend's DNS instructions. Keep Forward Email's MX records for receiving, and check that no new record replaces them or your existing SPF record.
2. Create an API key with sending access only, restricted to that domain, at resend.com/api-keys. Keep it in your password manager. Do not put it in `.env` or Netlify: the inbox does not read one from there.
3. Make sure the From address is routed to this inbox by Forward Email. Each send puts a Bcc copy to that address, and the copy coming back is how Sent learns the Message-ID recipients see.
4. Set `MAIL_SEND_FROM` (and, if you like, `MAIL_SEND_DAILY_LIMIT` or `MAIL_SEND_COPY_SELF`) in Netlify with Functions scope, or in `.env` for Docker Compose, then redeploy. With `MAIL_DOMAIN` set, the From address must be on that domain. Self-hosted behind a reverse proxy, also set `MAIL_SITE_URL` to the public origin: with it set, only that origin can send, and without it a proxy that rewrites the Host header makes every send a 403.
5. Open `/mail` as an admin, choose **Compose**, write to an address you control, choose **Review**, paste the key and **Send**. The key stays in the page's memory until you reload, **Lock** or choose **Forget key**. Within a minute or two, Sent should show the message as "Sent, copy received" with a delivered Message-ID ("Sent, unsigned copy received", with the ID marked unsigned, without `MAIL_HOOK_SIGNING_KEY`), and the copy should not appear in the inbox.

| Symptom | Check |
| --- | --- |
| No Compose button | `MAIL_SEND_FROM` is unset or invalid (the API names the setting), or you signed in with the reader role. |
| Failed: `validation_error` with 401 or 403 | The key is wrong, revoked, or not allowed to send for this domain, or the domain is not verified in Resend. Use **Forget key** and paste a new one. |
| Pending, or 503 "its record could not be saved" | Storage failed after Resend answered. Stay on the review and press **Send** again after a minute with the same Resend key. The repeat uses the same Resend idempotency key, and Resend's idempotency (24 hours) is what stops a second send; the inbox then saves the answer. A different Resend key is refused. A pending record nobody repeats shows as Not confirmed after 23 hours. |
| Not confirmed | Resend did not answer in time or returned a server error. The message may have been sent, and the inbox never repeats it; check with a recipient or in Resend before sending again. |
| Sent, but no copy received | The From address is not routed to this inbox, `MAIL_SEND_COPY_SELF` is `off`, the copy did not pass DMARC for your domain (or the provider's DMARC result did not name the domain), or it arrived more than an hour later. It is then in the inbox as ordinary mail. |
| 403 "Send from the inbox page" | The page's origin differs from `MAIL_SITE_URL`, or, without it, a proxy rewrote the Host header. Set `MAIL_SITE_URL` to the origin you open the inbox at. |
| 429 | The daily limit is reached. The response says when to retry. |

SMTP submission, IMAP and POP3 are not implemented. To send from another mail client, configure that provider separately and keep its credentials apart from both inbox secrets.

## Existing installations

Deploy the updated code with your existing secrets. Existing `msg/<id>` objects and the `index` array remain readable without migration. Set `MAIL_LABEL` and `MAIL_DOMAIN` if you want custom branding and domain guidance. To use the doctor, create a private `.env` with your existing settings plus `MAIL_SITE_URL`; do not generate replacement secrets unless you intend to rotate them.

Updates to the shared index now use conditional writes and bounded retries. If they cannot complete, the webhook returns 503. For messages with a Message-ID, retries with matching content and recipients reuse the first stored copy and repair a missing index entry after an interrupted save. Messages without a Message-ID cannot be reliably deduplicated. Retries of messages already saved by an older version may create a new copy. Mail whose subject is only spaces is now stored as "(no subject)", which changes its delivery ID once: a retry of such a message saved before this version is stored again. Storage writes span multiple objects and are not a transaction; this remains a small single-owner inbox rather than a high-volume mail platform.
