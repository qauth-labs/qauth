---
title: Browser Security Model
description: The cookies, CSRF protection, and response security headers behind QAuth's browser sign-in.
sidebar:
  order: 4
lastVerified: '2026-12-31'
---

A person signs in and consents on the ceremony app's pages under `/ui/*`, whose
forms post to the auth server's
[Interaction API](/reference/interaction-api/). Cookies, a CSRF value per step
and a strict set of response headers protect them. The ceremony app never sees a
cookie: the auth server sets and reads every one. The machine-to-machine OAuth/OIDC endpoints under
`/oauth/*` and `/auth/*` are JSON/bearer APIs and are **not** affected by the
cookie/CSRF mechanics below.

## Session cookie

| Attribute  | Value                                           |
| ---------- | ----------------------------------------------- |
| Name       | `__Host-qauth_session`                          |
| `HttpOnly` | always                                          |
| `SameSite` | `Lax`                                           |
| `Secure`   | on by default; gated by `SESSION_COOKIE_SECURE` |
| `Path`     | `/`                                             |
| `Domain`   | none (forbidden by the `__Host-` prefix)        |
| `Max-Age`  | the time left until the session's absolute end  |

- The cookie carries only signed session ids, `<kid>.<payload>.<mac>`: the
  `kid` of the realm cookie key that signed it, the session ids as base64url
  JSON, and an HMAC-SHA256 over the cookie's name, the realm id, the `kid` and
  the payload. The key is the realm's `cookie_hmac` key from the key store
  (#493), so a cookie verifies only in its own realm. The session itself lives
  server-side, in Postgres with Redis in front, so logout and revocation end it
  there. A cookie that does not verify, or names no live session, is cleared.
- The login-CSRF and wallet-flow cookies are signed the same way, with the same
  realm key.
- The `__Host-` prefix is browser-enforced: the cookie is rejected unless it is
  `Secure`, `Path=/`, and has no `Domain`. This isolates it from sibling
  subdomains.
- `Secure` is **on by default**, and it must stay on wherever a browser signs in:
  the `__Host-` prefix requires it. Local development needs no exception, as
  browsers take a `Secure` cookie over plain HTTP on `localhost`.
  `SESSION_COOKIE_SECURE=false` is for HTTP clients in tests only.

## Flow cookie

`__Host-qauth_flow` binds an interaction to the browser that started it. It has
the session cookie's attributes and holds one random secret per interaction,
for up to four at once; the interaction's record keeps only a SHA-256 of it. An
answer, a cancel and every read of personal data need it. Reading the current
step does not, as that read returns no personal data: the ceremony app's server
does it with the interaction's id alone.

## Device cookie

Every browser sign-in that starts a session sets `__Host-qauth_device` (#689),
with the session cookie's attributes and a `Max-Age` of 400 days, set again at
each sign-in. It holds a random 256-bit device id, signed with the realm cookie
key as `<kid>.<id>.<mac>`; the account keeps only a SHA-256 of the id bound to
the account, so its records do not tell which accounts share a browser. A browser
whose cookie is missing, or does not verify in the realm, is a new device: the
account's security log lists the sign-in's "new device" entry. The cookie grants
nothing: it signs no one in and is no proof of a factor.

## CSRF protection

These cookie-authenticated, state-changing browser endpoints ship today, and
**every one of them is CSRF-protected**, linking a wallet included:

| Endpoint                                                      | Token travels as                 | Mechanism                                                        |
| ------------------------------------------------------------- | -------------------------------- | ---------------------------------------------------------------- |
| `POST /interaction/v1-rc.0/{id}/answer`, `/cancel`, `/locale` | `csrf` form field or JSON member | The step's own value, with the origin check and the flow cookie. |

### Interaction API — one value per step

1. The step read returns `csrf`, a value for one answer of the step as it
   stands. The page puts it in its form.
2. An answer, a cancel or a language choice must come from the realm's origin
   (`Sec-Fetch-Site: same-origin`, or the realm's `Origin`), carry the flow
   cookie, and carry that value. They are checked in this order, before the
   answer reaches the sign-in engine.
3. A processed answer gives the step a new value, so a captured form cannot be
   sent again. An answer refused before it is processed leaves the value.

A foreign origin and a wrong value get one generic `403`, recorded as a
`request.csrf_rejected` event with `form: interaction`.

### Why the remaining endpoints do not carry a CSRF token

The account, developer and admin APIs, `/api/clients`, and the `/oauth/*`
endpoints an app's server calls (token, introspection, revocation, userinfo)
authenticate with a **bearer token or client credentials**, not the browser
session cookie. They carry no ambient-authority cookie, so CSRF does not apply.

## Response security headers (issue #113)

The auth server sets these headers on every answer of its public listener and of
the admin listener: a page, an API answer, a `404`, the `421` of a host that
names no realm, and the refusal of a request it cannot read.

- **Content-Security-Policy** (strict, nonce-based):
  `default-src 'self'`, `script-src 'self' 'nonce-…'`, `style-src 'self' 'nonce-…'`,
  `img-src 'self' data:`, `font-src 'self' data:`, `connect-src 'self'`,
  `form-action 'self'`, `object-src 'none'`, `frame-ancestors 'none'`,
  `base-uri 'self'`. The server-rendered pages link one stylesheet, the design
  system's, and load its fonts: same-origin files under `/assets/ui/`, which
  `style-src 'self'` and `font-src 'self'` allow without a nonce. A fresh
  per-request nonce authorises the inline `<style>` a page adds for rules of its
  own, such as the wallet's return page; there is **no** `'unsafe-inline'` for
  scripts, so an injected `<script>` is refused by the browser. The refusal of a
  request that no route could take, such as a path that is not valid
  percent-encoding, names no nonce: it is JSON, not a page. The realm and client
  logos and the provider icons have a stricter policy of their own.
- **Strict-Transport-Security**: `max-age=31536000; includeSubDomains; preload`
  (one year, preload-eligible). Gated by `SECURITY_HSTS_ENABLED` /
  `SECURITY_HSTS_MAX_AGE`; keep enabled in production behind TLS.
- **X-Frame-Options**: `DENY` — clickjacking protection.
- **X-Content-Type-Options**: `nosniff`.
- **Referrer-Policy**: `no-referrer`.

`@fastify/helmet` adds a few more with its defaults, such as
`Cross-Origin-Opener-Policy: same-origin`. The admin console lists all of them on
its security headers page.

Two kinds of answer have none of these headers. The internal listener serves
other processes, never a browser. And Node.js and Fastify write a few refusals
themselves, such as the `503` of a server that is closing.

A proxy in front of the auth server that adds one of these headers must replace
the server's own, or the answer carries it twice.

The ceremony app's pages under `/ui/` get their headers from the reverse proxy,
which enforces them over whatever the app sends
([Reverse proxy](/operate/reverse-proxy/)). They allow a form to lead to the
realm's own origin only. Chromium and WebKit apply `form-action` to the redirects
after a form post too, so a form post that ends at a client gets a page of the
auth server that leads on, not a redirect.

### The consoles and the developer portal

The account console, the admin console and the developer portal each have a host
of their own, and each sets its own headers on every answer, a redirect, a refusal
and a static file included:

- **Strict-Transport-Security**: `max-age=31536000`, one year. A browser that
  opened the app over `https` keeps to `https` on that host for as long, on every
  port. An app sends the header once its public URL (`ACCOUNT_CONSOLE_URL`,
  `ADMIN_CONSOLE_URL`, `PORTAL_URL`) is `https` and names no loopback host, such
  as `localhost`: a rule for `localhost` would stop every other program on that
  machine that answers plain `http`. There is no `includeSubDomains` and no
  `preload`, because an app speaks for its own host alone.
- **X-Frame-Options**: `DENY`, beside `frame-ancestors 'none'` in the
  Content-Security-Policy.

`SECURITY_HSTS_ENABLED` and `SECURITY_HSTS_MAX_AGE` are the auth server's
settings, and each app reads them from its own environment with the same defaults
and checks. With `docker-compose.yml`, a value in `.env` reaches all four: to
change one app alone, set it on that app's service, so that the sign-in host keeps
its own. The [upgrade guide](/operate/upgrades/#the-consoles-and-the-portal-tell-browsers-to-use-https)
says what to look for before the first answer with the header, and how to take the
rule back.

### Swagger UI exception

The strict CSP would break Swagger UI (it bundles inline scripts/styles), so its
page and files under `/docs` are served a relaxed CSP that permits
`'unsafe-inline'` for its own scripts and styles. It is off in production unless
`ENABLE_SWAGGER=true`. Each client address may make `HEALTH_RATE_LIMIT_MAX`
requests to it per `HEALTH_RATE_LIMIT_WINDOW` seconds, counted in the process's
memory and apart from those to `/health` and `/ready`.

Nothing else has a relaxed policy, whatever the environment of the client: a path
under `/docs` that does not exist answers its `404` with the strict one.

## Related configuration

| Env var                 | Default    | Purpose                                                                    |
| ----------------------- | ---------- | -------------------------------------------------------------------------- |
| `SESSION_COOKIE_SECURE` | `true`     | `Secure` flag on the session cookie.                                       |
| `SESSION_COOKIE_TTL`    | `86400`    | Session lifetime (seconds), absolute from sign-in. Use does not extend it. |
| `SECURITY_HSTS_ENABLED` | `true`     | Emit the HSTS header, in the auth server, both consoles and the portal.    |
| `SECURITY_HSTS_MAX_AGE` | `31536000` | HSTS `max-age` (seconds).                                                  |

## See also

- [Hosted UI](/integrate/hosted-ui/) — the sign-in these protections sit under, and every cookie.
- [Environment-Aware Authorization](/operate/environment-authorization/) — the per-client profile. It changes none of the above.
- [Keys](/operate/keys/) — the signing-key side of QAuth's security posture.
