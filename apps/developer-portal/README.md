# Developer Portal

TanStack Start application that lets QAuth users sign in, sign up on the realm's hosted page, and manage their OAuth clients and resource servers.

> For the user-facing guide to this app — the session model, every flow, and an honest account of
> where it's still thin — see the [Portal guide](https://docs.qauth.dev/portal/guide/) on the docs
> site. This README covers the code layout for someone already working in it; the site is for
> someone deciding how the portal works.

## Architecture

The portal signs developers in through the realm's `/oauth/authorize` as the
system client: a `private_key_jwt` client with the `web_redirect` first-party
profile (ADR-017 phase F0 and Decision 12). It is a backend for frontend
(ADR-019 Decision 3), built on `@qauth-labs/node`:

- `GET /auth/login` sends the browser to `/oauth/authorize` with PKCE, `state`
  and `nonce`, taking the endpoint from the realm's discovery document.
- `GET /register` starts the realm's hosted sign-up the same way, with
  `prompt=create`. The sign-in page links to it only while the realm offers
  sign-up: its discovery document lists `create` in `prompt_values_supported`
  while the realm's `accounts.allowSignUp` is on. The portal reads the document
  at most every five minutes, so the link follows the switch within that time.
  While sign-up is off, or discovery cannot be read, there is no link and
  `/register` leads to `/login`. The email address is verified on the hosted
  page, so the portal has no page for it.
- `GET /auth/callback` checks `state` and `iss`, redeems the code at
  `/oauth/token` with a client assertion, keeps the tokens in the server's
  session store and sets `__Host-qauth_portal_session`, an HttpOnly cookie that
  holds the session id and nothing else.
- Server functions take the access token from that session, refreshing it on
  the server when it is due. No access or refresh token reaches the browser;
  the ID token passes through it only as the sign-out redirect's
  `id_token_hint`.
- `POST /auth/logout` (same origin only) revokes the refresh token at
  `/oauth/revoke` with a client assertion, clears the cookie and sends the
  browser to the realm's end-session endpoint, which returns it to `/login`.

The session store is in memory: a portal of more than one instance needs
sticky sessions, and a restart signs everyone out. Sessions last 8 hours at
most, and end sooner if the realm stops refreshing them.

## Environment variables

| Variable                 | Required | Default    | Description                                                                                       |
| ------------------------ | -------- | ---------- | ------------------------------------------------------------------------------------------------- |
| `AUTH_SERVER_URL`        | Yes      | —          | Base URL the **server** uses to reach auth-server (e.g. `http://localhost:3000`)                  |
| `PORTAL_ISSUER`          | Sign-in  | —          | The issuer of the realm the system client is in: `https`, or `http` on a loopback host            |
| `PORTAL_CLIENT_KEY_FILE` | Sign-in  | —          | File holding the system client's private JWK, with its `alg`                                      |
| `PORTAL_URL`             | Sign-in  | —          | The portal's public origin: callback `<origin>/auth/callback`, sign-out return `<origin>/login`   |
| `PORTAL_CLIENT_ID`       | No       | `system`   | The system client's `client_id`: the auth server's `SYSTEM_CLIENT_ID`                             |
| `PORTAL_TRUST_PROXY`     | No       | —          | Proxy in front of the portal allowed to report the client address; single IPs, comma-separated    |
| `PORTAL_TWIN_URL`        | No       | —          | Origin of the other realm's portal of a sandbox pair, which the flow test console links to        |
| `SECURITY_HSTS_ENABLED`  | No       | `true`     | `false` sends no `Strict-Transport-Security` for the portal's host; the auth server's own setting |
| `SECURITY_HSTS_MAX_AGE`  | No       | `31536000` | The `max-age` of that header, in whole seconds; the auth server's own setting                     |

The three sign-in variables go together, all or none. With none, the portal
starts with sign-in not set up, and its sign-in page says so. With them, it
checks the system client's row before it listens: it reads the realm's
discovery document, then revokes a random token with a client assertion. If
the row does not take the portal's key (another key, another authentication
method, no such client), the portal refuses to start. The migration runner
provisions the row (`SYSTEM_CLIENT_REDIRECT_URI` and `SYSTEM_CLIENT_JWKS` or
`SYSTEM_CLIENT_JWKS_URI`) with the callback, the sign-out page, the developer
API's audience, the scopes the portal signs in with and the `register` hosted
flow, without which the realm refuses the portal's sign-up.

The portal itself listens on **3001**; auth-server is on **3000**.
`AUTH_SERVER_URL` points at auth-server, never at the portal.

The server reads every variable when it starts. None is built into the browser's
code (`src/environment.test.ts`), so one build, and one image, serves any
deployment. Each release from 0.4.0 on publishes that image
([Published images](https://docs.qauth.dev/operate/images/)).

Under Docker Compose, `PORTAL_AUTH_SERVER_URL` sets `AUTH_SERVER_URL`, which
defaults to `http://auth-server:3000` on the Compose network. See the
[Docker guide](https://docs.qauth.dev/operate/docker/#environment-variables).

See `.env.example` at the repo root for sample values.

## Server layer

All server-only code lives under `src/server/`:

- `config.ts` — reads `AUTH_SERVER_URL` (a missing one stops the server at startup)
- `settings.ts` — the sign-in settings and the client key file
- `portal-auth.ts` — sign-in, callback, sign-out and the server-side session (`@qauth-labs/node`)
- `handler.ts`, `headers.ts`, `request-nonce.ts` — answers every request with the portal's security headers: a `Content-Security-Policy` with a nonce for the page's own inline scripts, `frame-ancestors 'none'`, `nosniff`, no referrer to other sites and, once `PORTAL_URL` is `https` and names no loopback host, `Strict-Transport-Security`
- `startup-check.ts` — the system client's row check before the server listens
- `sign-in-routes.ts` — answers `/auth/login`, `/auth/callback` and `/auth/logout` (`src/routes/auth/`), and `/register`
- `sign-in-limit.ts`, `ip-address.ts` — the per-address limit on starting a sign-in
- `trust-proxy.ts` — parses `PORTAL_TRUST_PROXY` for the srvx server in `src/node-entry.ts` (an invalid value stops it at startup)
- `auth-server-client.ts` — `AuthServerClient`, given the configuration: typed `fetch` wrappers for each auth-server endpoint, always returning `Result<T>` (never throws)
- `actions/` — TanStack Start server functions (`createServerFn`) consumed by route files

## Running tests

```bash
pnpm nx test developer-portal
```
