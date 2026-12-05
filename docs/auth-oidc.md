# Sign-in with an identity provider (OIDC)

Status: implemented in 0.4. Off by default. With `MAIL_OIDC_ENABLED` unset, the `/mail/auth/*` routes don't exist and every 0.3 route behaves as before. The one addition is `GET /mail/api/session`, which tells an already-authenticated caller who they are.

## Why

The reader has one shared password. Everyone who reads the inbox uses the same secret, nobody can be removed without changing it for everyone, and the audit log can't tell people apart. Teams that share a `support@` or `hello@` inbox need per-person sign-in, roles and clean offboarding. Their identity provider (IdP) already handles accounts, MFA and leavers.

This change adds OpenID Connect sign-in against any standards-compliant IdP (Okta, Microsoft Entra ID, Google, Keycloak, Authentik and others). People get the `reader` or `admin` role from their groups. The shared password stays available as a fallback until the owner turns it off.

## Goals and non-goals

Goals:

- Authorization Code flow with PKCE (S256), discovered from the issuer's `/.well-known/openid-configuration`.
- ID tokens verified against the issuer's JWKS, with `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce` and `state` checks and a fixed clock tolerance.
- Server-side sessions in the existing store, held in an `HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-` cookie. Sessions are revocable, and sign-out deletes them.
- Group or role claims mapped to `reader` and `admin` by configuration. Each API route checks the role it needs.
- Audit events for sign-in, sign-out, denied sign-in and denied access, with a pseudonymous actor ID and no personal data.
- Testable locally and in CI against a mock IdP, with no real accounts or secrets.

Non-goals for this release (see [follow-ups](#follow-ups)): SCIM provisioning, IdP-initiated or back-channel logout, a userinfo fallback for groups, and CLI sign-in through the IdP.

## Library choice

[`oauth4webapi`](https://github.com/panva/oauth4webapi) 3.8.9, pinned exactly:

- **Certified.** Its author has certified it against the OpenID Foundation's Basic, FAPI 1.0 and FAPI 2.0 Relying Party conformance profiles.
- **Small.** It has zero dependencies, is MIT-licensed and is published with npm provenance. It uses only Web Crypto and `fetch`, which Node 22 and Netlify Functions provide.
- **Maintained.** It is actively maintained by the author of `jose` and `openid-client`, and is widely used.
- **Complete for this flow.** It covers discovery with exact issuer matching, PKCE, the RFC 9207 `iss` response parameter, token requests, ID token claim validation, and JWS signature verification against a cached JWKS with key-rotation handling.

This project writes the glue: configuration, cookies, sessions, roles and audit events. It does no cryptography of its own beyond generating random session IDs and hashing them with SHA-256.

The alternatives were weaker fits:

- `openid-client` wraps the same library but adds `jose` for JWE decryption, which isn't needed here.
- `jose` alone would mean hand-writing the protocol steps.
- A full framework such as Passport or Auth.js would pull in session and middleware layers this handler doesn't use.

The library verifies ID token *claims* by default. It verifies the token's *signature* only when asked. OIDC Core allows skipping that check for tokens received directly from the token endpoint over TLS. This design asks anyway (`validateApplicationLevelSignature`), so a compromised TLS path or a confused token endpoint still can't mint a session.

## Configuration

All settings are server-side environment variables. None are committed to the repository.

| Variable | Default | Meaning |
| --- | --- | --- |
| `MAIL_OIDC_ENABLED` | unset (off) | `true` (any case) turns on IdP sign-in. Any other value keeps it off. |
| `MAIL_SITE_URL` | (existing) | The inbox's HTTPS origin. The redirect URI is `MAIL_SITE_URL/mail/auth/callback`. Browsers must send it as the `Origin` of state-changing requests. Never derived from request headers. |
| `MAIL_OIDC_ISSUER` | required | Exact issuer identifier, such as `https://example.okta.com/oauth2/default`. HTTPS only. Plain HTTP is accepted only for loopback hosts, which the local mock IdP uses. |
| `MAIL_OIDC_CLIENT_ID` | required | The client ID registered at the IdP. |
| `MAIL_OIDC_CLIENT_SECRET` | unset | If set, the inbox authenticates to the token endpoint with `client_secret_basic`. If unset, it acts as a public client protected by PKCE. |
| `MAIL_OIDC_SCOPES` | `openid email profile` | Scopes to request. `openid` is always included. Some IdPs need `groups` added. |
| `MAIL_OIDC_ROLE_CLAIM` | `groups` | The top-level ID token claim holding group names, group IDs or roles. It may be a string or an array of strings. Only `groups`, `roles`, `email` (needs `email_verified: true`) and `sub` are accepted. Any other name, such as `name` or `preferred_username`, which users can often edit, makes the configuration invalid and sign-in stays off. |
| `MAIL_OIDC_ROLES` | required | JSON mapping roles to claim values, such as `{"admin":["inbox-admins"],"reader":["inbox-readers"]}`. |
| `MAIL_OIDC_SESSION_HOURS` | `8` | Absolute session lifetime, a whole number from 1 to 24. Lowering it also shortens sessions that are already signed in. |
| `MAIL_OIDC_SESSION_EPOCH` | unset | Any label, such as a date. Changing it ends every IdP session, for example after an incident. |
| `MAIL_PASSWORD_LOGIN` | `on` | `off` refuses the shared `MAIL_PASSWORD`, including for the CLI and doctor. Turn it off after confirming IdP sign-in works. Only `on` keeps the password (case and spaces ignored). Any other value turns it off, and the log names the setting. |

Invalid configuration fails closed. If `MAIL_OIDC_ENABLED=true` but a setting is missing or malformed, nobody can sign in through the IdP. The function log names the bad setting without its value, and the audit log records `signin_denied` with the reason `not_configured`. Password sign-in is unaffected.

## Roles and route permissions

There are two roles. `admin` includes everything `reader` can do. Someone whose claim matches an `admin` value is an admin, even if they also match a `reader` value. Someone who matches neither is refused at sign-in (`no_role`), and no session is created.

| Route | Who may call it |
| --- | --- |
| `GET /mail` | Anyone. The page holds no mail and no credentials. |
| `GET /mail/auth/login` | Anyone, when OIDC is on. Starts sign-in. |
| `GET /mail/auth/callback` | The browser returning from the IdP. |
| `POST /mail/auth/logout` | A session holder, from the inbox origin. |
| `GET /mail/api/session` | reader, admin, password |
| `GET /mail/api/messages`, `GET /mail/api/messages/<id>` | reader, admin, password |
| `DELETE /mail/api/messages/<id>` | admin, password |
| `GET /mail/api/status` | admin, password. It shows deployment readiness. |
| `POST /mail/hook/<secret>` | The webhook secret, unchanged. |

The shared password, while enabled, carries the `admin` role, as it does today. A role the caller lacks returns `403` and an `access_denied` audit event. The `/mail/auth/*` routes return `404` while OIDC is off.

## Sign-in flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant I as Inbox (/mail)
    participant P as Identity provider
    B->>I: GET /mail/auth/login
    I->>P: Discovery (cached up to 1 hour)
    I-->>B: 302 to authorization endpoint, plus transaction cookie (state, nonce, PKCE verifier)
    B->>P: Authenticate (MFA and policy live here)
    P-->>B: 302 to /mail/auth/callback?code&state&iss
    B->>I: GET /mail/auth/callback (transaction cookie sent, SameSite=Lax)
    I->>I: Check state and iss, then clear the transaction cookie
    I->>P: POST token endpoint (code, PKCE verifier, redirect_uri)
    P-->>I: ID token
    I->>P: JWKS (cached up to 5 minutes)
    I->>I: Verify signature and claims, map claim to role
    I-->>B: 303 to /mail/, plus session cookie (SameSite=Strict)
    B->>I: fetch /mail/api/... (session cookie)
```

1. **Login.** The inbox generates a 32-byte `state`, `nonce` and PKCE `code_verifier`. It stores them together in a short-lived transaction cookie and redirects to the IdP. The redirect carries `response_type=code`, `code_challenge_method=S256`, the exact configured `redirect_uri` and the configured scopes. If the browser presents a session cookie, that session is deleted and the cookie cleared first. Login is a same-origin navigation, so the `SameSite=Strict` cookie arrives here, but not at the callback. Nothing is written to storage before a successful sign-in, so anonymous traffic can't fill the store.
2. **Callback.** The transaction cookie is cleared on every outcome, which makes the callback single-use. The response must:
   - carry `state` equal to the cookie's value;
   - carry no duplicate parameters;
   - include an `iss` equal to the configured issuer if present, and include it at all if the IdP advertises `authorization_response_iss_parameter_supported`;
   - carry no `error` and no implicit or hybrid tokens.
3. **Token exchange.** The code, the verifier and the same `redirect_uri` are posted to the discovered token endpoint, under the callback's single 8-second deadline (shared with discovery and the key-set fetch) and the 256 KB response cap, inside the function's own time limit. An ID token is required.
4. **ID token validation.**
   - **Algorithm and signature.** The algorithm must be asymmetric: RS, PS, ES or EdDSA. `none` and HMAC are refused, and RSA keys must be at least 2048 bits. The signature must verify against the issuer's JWKS.
   - **Issuer and audience.** `iss` must equal the discovered issuer exactly. `aud` must contain the client ID, and with several audiences `azp` must equal it.
   - **Timing.** `exp` and `iat` must be present. `exp`, and `nbf` if present, must hold within a 60-second clock tolerance.
   - **Subject and nonce.** `sub` must be present, and `nonce` must equal the transaction nonce.
5. **Role mapping.** The configured claim is read from the validated ID token. If the claim is `email`, the token must also say `email_verified: true`.
6. **Session.** The inbox:
   - creates a new random ID, so a session ID is never reused or chosen by anyone else;
   - stores the session record with a fingerprint of the configuration that granted it;
   - sets the cookie and redirects to the fixed path `/mail/`;
   - clears out expired session records.

Errors redirect to `/mail/?signin=failed` or `/mail/?signin=denied`. Those are fixed values; no IdP text is reflected.

## Sessions

| Property | Value |
| --- | --- |
| Cookie | `__Host-inbox-session`: 32 random bytes, base64url. `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=<lifetime>`. The `__Host-` prefix stops sibling subdomains or plain-HTTP responses from setting or overwriting it. |
| Server record | `security/session/<SHA-256 of the ID>` holds actor, role, display name, configuration fingerprint, creation time and expiry. Hashing the key means a copy of storage doesn't yield usable cookies. It works with Netlify Blobs and the optional PostgreSQL store. |
| Lifetime | Absolute, 8 hours by default. There is no sliding renewal. Roles are fixed at sign-in, so an IdP group change applies at the next sign-in. |
| Rotation | Every sign-in issues a new ID, and starting a sign-in deletes the session the browser holds (session fixation). There is no rotation within a session. Concurrent requests from one tab would race a rotation and sign people out, and a stolen cookie is usable at once, so rotation would add little over a short absolute lifetime and server-side revocation. |
| Sign-out | `POST /mail/auth/logout` from the inbox origin deletes the server record and expires the cookie. |
| Cleanup | Browsers drop the cookie when the session expires, so each successful sign-in deletes expired records. PostgreSQL does this in one query; Blobs reads each session record, which is cheap for a team-sized inbox. |
| Kill switch | Changing `MAIL_OIDC_SESSION_EPOCH`, the issuer, the client ID, the role claim or the role mapping ends every session for good. A session is valid only under the configuration fingerprint it was created with. Turning `MAIL_OIDC_ENABLED` off makes sessions unusable while it is off. They come back if it is turned on again unchanged, so change the epoch too when revoking. |
| Transaction cookie | `__Host-inbox-oidc` holds `state.nonce.verifier`. `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`. Lax is required so it comes back on the IdP's cross-site redirect. It is unsigned on purpose. The `__Host-` prefix means only this origin can set it, its values are random and checked against the IdP's responses, and it holds no redirect target. |

An authenticated API request costs one store read, the session lookup. Session IDs have 256 bits of entropy, so session requests skip the password throttle, which exists to slow guessing of a human-chosen secret.

**Same-origin rule.** Cookies are scoped to an origin, so any script running on the inbox's origin can call the API with the signed-in person's session. Deploy the inbox on an origin that serves nothing else, such as a dedicated subdomain or the Netlify site that hosts only the reader and the static demo. For the same reason, attachments are always downloaded as `application/octet-stream` and never rendered in the inbox origin, and the reader allows only its own script by hash.

## Cross-site request protection

- The session cookie is `SameSite=Strict`, so cross-site requests don't carry it.
- Cookie-authenticated API requests are refused (`403`, `access_denied`, reason `origin`) in two cases. Either the browser's `Sec-Fetch-Site` is present and not `same-origin`, or the method is not `GET`/`HEAD` and `Origin` doesn't exactly equal `MAIL_SITE_URL`.
- Sign-out is a `POST` with the same origin check, so a link or image can't sign someone out. It also deletes the server record while the configuration is invalid. Starting sign-in (`GET /mail/auth/login`) ends the browser's current session only when the browser marks the request as the inbox's own (`Sec-Fetch-Site` absent, `same-origin` or `none`), so a link or image on another site can't do it either.
- Calls to the provider share one 8-second deadline per sign-in step, and responses over 256 KB are refused (`idp_unavailable`).
- When an ID token is refused, the log has one line such as `OIDC sign-in refused (id_token_invalid): OAUTH_JWT_CLAIM_COMPARISON_FAILED/aud`: the library's error code and, where it has one, the claim name. Never a claim value.
- Requests that carry an `Authorization` header use the password path exactly as in 0.3. Cookies are ignored on that path, and the password path doesn't depend on ambient credentials.

## Audit events

Events keep the `evolve-inbox.audit.v1` schema. Every event has `schema`, `at`, `event` and `surface`. Identity events add up to three fields, each from a closed set:

| Field | Values |
| --- | --- |
| `actor` | 16 hex characters: the first 64 bits of `SHA-256(issuer + "\n" + sub)`. Stable per person and IdP, with no email, name or raw subject. Absent for the shared password and the webhook. |
| `role` | `reader` or `admin`, on `signin_succeeded`. |
| `reason` | On `signin_denied`: `not_configured`, `no_transaction`, `idp_error`, `callback_invalid`, `token_rejected`, `id_token_invalid`, `idp_unavailable`, `email_unverified`, `no_role`. On `access_denied`: `role`, `origin`. On `auth_rejected`: `session`. |

| Event | When |
| --- | --- |
| `signin_succeeded` | A session was created (`actor`, `role`). |
| `signin_denied` | Sign-in stopped. `actor` is present only once a valid ID token identified the person (`no_role`, `email_unverified`). |
| `signout` | A session was deleted by sign-out (`actor`). |
| `access_denied` | Authenticated, but the role or request origin doesn't allow the action. |
| `auth_rejected` | As in 0.3. With `reason: session` for an unknown or expired session cookie. |
| `message_deleted` | As in 0.3, plus `actor` when an IdP user deleted it. |

To find who an `actor` is, compute it from the IdP's subject for that user, for example `printf '%s\n%s' "$ISSUER" "$SUB" | sha256sum | cut -c1-16`, or match timestamps against the IdP's own sign-in log. Signed-in users can see their own ID at `GET /mail/api/session`. Existing events for the password and webhook are unchanged byte for byte.

## Threat model

| Threat | Mitigation | Tested by |
| --- | --- | --- |
| Cross-site request forgery against the API or sign-out | `SameSite=Strict` session cookie, plus `Origin` and `Sec-Fetch-Site` checks on cookie requests. Sign-out is `POST`-only. | `oidc.test.mjs`: cross-site delete and sign-out refused |
| Login CSRF (attacker signs the victim into the attacker's account) | `state` bound to the browser's transaction cookie, plus PKCE and `nonce`. Missing or mismatched values stop sign-in. | state mismatch, missing transaction |
| Authorization code injection or replay | PKCE S256. The verifier never leaves the server and the browser's cookie, and the IdP refuses a reused code. The transaction cookie is cleared at callback. | code replay, wrong verifier |
| ID token replay or substitution | ID tokens are accepted only from the token endpoint, never from the browser. `nonce` ties the token to this transaction. The signature and `aud`/`azp` are checked, and `exp`/`nbf` with 60 s tolerance. | nonce mismatch, wrong audience, expired, not yet valid, bad signature |
| Algorithm confusion | Asymmetric allowlist on both the claims check and the signature check. `none` and `HS*` are refused, and RSA keys must be at least 2048 bits. | `alg: none`, `HS256` refused |
| Open redirect | No return-to parameter. After sign-in the browser always goes to `/mail/`, and errors go to fixed query values. `redirect_uri` comes from `MAIL_SITE_URL`, not from `Host` or `X-Forwarded-*`. | callback ignores supplied targets |
| Mix-up attacks | One configured issuer. The discovered `issuer` must match it. The `iss` response parameter (RFC 9207) must match when present, and must be present when the IdP advertises support. ID token `iss` must match exactly. | wrong `iss` parameter |
| JWKS rotation and key injection | Keys come only from the discovered `jwks_uri` over TLS and are cached up to 5 minutes. An unknown `kid` causes a refetch when the cache is at least 60 seconds old, which also limits refetches an attacker can cause. A key that isn't in the IdP's JWKS is never trusted. | rotation picks up a new key; foreign key refused |
| Session theft | `HttpOnly`, `Secure`, `__Host-`, absolute lifetime and server-side revocation. Dedicated-origin rule, and attachments are never rendered. | cookie attributes, sign-out revokes, expiry |
| Session fixation | New random ID at every sign-in. Starting a sign-in revokes the session the browser holds. | a new sign-in revokes the previous session |
| Account confusion through unverified email (the "nOAuth" class) | Identity is `iss` + `sub`, never email. Mapping roles on `email` requires `email_verified: true`. | unverified email refused |
| Stale access after offboarding, or after a mapping mistake | Roles are evaluated at each sign-in, and sessions end within the lifetime. Changing the epoch or the role mapping revokes every session. SCIM deprovisioning is a follow-up. | expiry, configuration changes |
| IdP outage | Fails closed for IdP sign-in. The password fallback stays available unless `MAIL_PASSWORD_LOGIN=off`. | discovery failure |
| Storage exhaustion by anonymous users | No writes before a validated sign-in. Login and callback failures write nothing. Expired records are cleared at each sign-in. | expired records cleared |
| Personal data in logs | Pseudonymous `actor` and closed reason codes. Tokens, codes, cookies, emails, names and subjects are never logged. | audit privacy assertions |

**Out of scope.** These are not defended here:

- A compromised IdP or IdP admin account.
- Malware in the user's browser.
- Denial of service against the IdP.
- Script injected on the same origin by other software on that origin. The dedicated-origin rule covers this.

## Testing locally with a mock IdP

No real IdP account or secret is needed.

```sh
npm ci
node --test test/oidc.test.mjs   # unit and integration tests against an in-process mock IdP
npm run dev:oidc                 # inbox and mock IdP on localhost, with fictional mail
npm run test:e2e                 # includes the browser sign-in flow
```

`npm run dev:oidc` starts a mock IdP at `http://localhost:4196` and the inbox at `http://127.0.0.1:4195/mail`. They run on different sites, so the cross-site redirect and `SameSite` behavior match production. The mock IdP signs ID tokens with a key generated at startup and offers three fictional people:

- Avery, admin;
- Riley, reader;
- Casey, in no mapped group.

The mock is test-only code in `test/mock-idp.mjs`. The unit tests drive it through an injected `fetch` with no network. They tamper with its tokens to check that bad signatures, wrong audiences, expired tokens, nonce mismatches, replayed codes and rotated keys are handled.

## Turning it on (owner)

1. Deploy this release. Nothing changes until step 3.
2. At the IdP, register a web application:
   - grant type authorization code, with PKCE allowed or required;
   - sign-in redirect URI `https://YOUR-SITE/mail/auth/callback`;
   - groups (or app roles) included in the ID token.

   Create the groups, or reuse existing ones.
3. In Netlify, set these for the Functions scope and production context, then redeploy:
   - `MAIL_OIDC_ENABLED=true`
   - `MAIL_SITE_URL` (it may already be set)
   - `MAIL_OIDC_ISSUER`
   - `MAIL_OIDC_CLIENT_ID`
   - `MAIL_OIDC_CLIENT_SECRET` (if confidential)
   - `MAIL_OIDC_ROLES`
   - any optional settings
4. Sign in as an admin and as a reader. Check that a reader can't delete. Check the audit events in the function log.
5. When IdP sign-in is trusted, set `MAIL_PASSWORD_LOGIN=off` and redeploy. The CLI and the doctor's authenticated check need the password, so they stop working.

**Rollback.** Unset `MAIL_OIDC_ENABLED` and redeploy. Existing sessions stop working at once, and password sign-in works as before (unless it was turned off). To revoke every session permanently, also change `MAIL_OIDC_SESSION_EPOCH`.

**IdP notes.** These come from each provider's documentation; only the mock IdP is tested here.

- **Okta.** Add a `groups` claim (filter, for example "starts with inbox-") to the authorization server's ID token and request the `groups` scope if you made it scope-bound. The issuer looks like `https://YOUR-ORG.okta.com/oauth2/default`.
- **Microsoft Entra ID.** Enable the `groups` claim in token configuration. The values are group object IDs, so put those IDs in `MAIL_OIDC_ROLES`. Alternatively, use app roles with `MAIL_OIDC_ROLE_CLAIM=roles`. The issuer is `https://login.microsoftonline.com/TENANT-ID/v2.0`.
- **Google.** Google ID tokens have no group claim. Use `MAIL_OIDC_ROLE_CLAIM=email` with verified addresses in `MAIL_OIDC_ROLES`, or put a broker such as Keycloak in front.
- **Keycloak and Authentik.** Add a group-membership mapper that emits a top-level `groups` claim (full path off in Keycloak).

## Cost

No new service. IdP sign-in costs one store write per sign-in and one read per API request. That is fewer operations than the password path, which reserves and releases a throttle slot on every request. The mock IdP and tests run locally and in CI. Okta, Entra ID and Google offer free tiers or are already part of a workspace. Keycloak and Authentik are free to self-host.

## Follow-ups

- **SCIM 2.0 deprovisioning.** A `/scim/v2/Users` endpoint for create and deactivate. It would keep a per-user record checked on each request, so a deactivated user's open session stops on the next request rather than at expiry.
- **IdP logout.** RP-initiated logout via `end_session_endpoint`, so signing out of the inbox can also end the IdP session, and back-channel logout.
- **Groups from userinfo.** For IdPs that keep groups out of the ID token.
- **CLI sign-in.** Device authorization grant, or verified IdP access tokens, so the CLI works with `MAIL_PASSWORD_LOGIN=off`.
- **Step-up for deletion.** Require recent authentication (`max_age`, `acr`) before deleting.
- **Doctor check.** A doctor check for OIDC configuration and discovery reachability.
