# Admin console

The console of a realm's administrators: realms, clients, users, sign-in policy, events and,
for a federation-operator deployment, the federation section (ADR-020 §1 and §3, ADR-019
Decisions 5 and 7). This is its first version (#573): the app, its shell and the rules every
request meets. It has no screens yet; they come with the admin API.

The console is a separate, replaceable client of public APIs. It holds no private key and no
signing key, and its only secret is its own session secret. It is a client of the operator realm
(the default realm in simple mode), with DPoP-bound tokens and a passkey step-up for security
operations, and it will keep its session on its own server, the tokens staying with the server
(ADR-019 Decision 3). Sign-in, that session store and the step-up come with the sessions area and
the API families: until then no request has a session, and every protected page sends the
browser to the signed-out page. The federation section is part of this app, not an app of its
own.

The app is a TanStack Start app that hydrates, on the developer portal's srvx entry
(`src/node-entry.ts`). It sets its own headers, so each answer carries a script nonce of its own
(ADR-020 §6, "Spike result": Start's hydration writes inline script).

## Pages

| Path          | What it shows                                                                                                                                   |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `/signed-out` | The signed-out page: sign-in is not set up yet, so nothing else opens.                                                                          |
| `/`           | The start page for a signed-in person. With no session it redirects (`307`) to `/signed-out`, as every page under `src/routes/_signed-in` does. |

A path no route matches gets the not-found page (`404`), and a page that fails gets the error page
(`500`). Both are `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too, wherever the route sits in the tree (the router's default error and not-found pages). A
route whose guard or loader fails keeps its cause out of the page: the router writes only an
error with no message into the page's state for the browser, and the cause goes to the log
(`src/router.tsx`). Every page is `libs/ui`'s `AppShell`, desktop first; it still works on a 360 px phone (ADR-020
§5, criterion 7).

## Request rules

`src/server/handler.ts`, in this order:

1. A body declared larger than 1 MiB (`Content-Length`) gets `413`, and the connection closes.
   The console reads no request body: one with no declared length is never read, so a `POST` gets
   `405` and a `GET`'s body is discarded unread, within the request time limit below.
2. Any method but `GET` and `HEAD` gets `405`.
3. `GET /health` answers `200`, for the container's health check.
4. `/assets/*` is the client build, each file named by a hash of its content and served
   `max-age=31536000, immutable`; a missing one is a `404` page with `no-store`.
5. A path under `/_serverFn` gets the `404` page: the console has no server function yet, and
   Start's endpoint for them is never reached.
6. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

Every answer carries these headers (`src/server/headers.ts`), whichever rule gave it:

| Header                    | Value                                                                                                                                                                                                                        |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self' 'nonce-<new for each answer>'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy`         | `no-referrer`                                                                                                                                                                                                                |
| `X-Content-Type-Options`  | `nosniff`                                                                                                                                                                                                                    |

Start writes the nonce on every inline script it renders (the router's state and the hydration)
and in a `<meta property="csp-nonce">`, where the router reads it in the browser. No answer is
stored by a cache, so no nonce is ever served twice.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                       | Default          | What it does                                                                                                                                                                           |
| ------------------------------ | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ADMIN_CONSOLE_SESSION_SECRET` | required         | The console's own session secret, 32 characters or more (`openssl rand -base64 48`). It is to protect the session cookie; nothing reads it until the sessions area builds the session. |
| `ADMIN_CONSOLE_TRUST_PROXY`    | none             | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused.                              |
| `PORT`, `HOST`                 | `3000`, every IP | Where the server listens.                                                                                                                                                              |

An invalid or missing setting stops the server before it listens. `src/environment.test.ts`
reads every use of the environment in the app's code and fails if it finds another variable, or
one whose name says it holds a key.

## Run, build, check

```bash
pnpm nx build admin-console        # dist/apps/admin-console: server/index.mjs and public/
ADMIN_CONSOLE_SESSION_SECRET="$(openssl rand -base64 48)" pnpm nx start admin-console
pnpm nx test admin-console           # the routes and their guard, rendered behind the request handler
pnpm nx lint admin-console
pnpm nx ui-checks admin-console    # axe, keyboard, phone, links and visual (apps/ui-checks)
```

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler (`src/testing/render.ts`). A parser reads every page they render: each script
carries the answer's nonce, and nothing is inline style or of another origin.

The browser checks build the app and serve it with `checks/serve.mts`, under its own headers.
CI's `console-smoke` job builds the image and checks its answers.

In `docker-compose.yml` the `admin-console` service sits behind the `consoles` profile, on port 3004:
set `ADMIN_CONSOLE_SESSION_SECRET` in `.env`, then `docker compose --profile consoles up -d admin-console`.
Without a service name the command starts both consoles, and the other one needs its own secret.

## Imports

The console imports `libs/ui` and no other workspace library: the Nx tag `type:console` allows
`scope:ui` alone. It may use the interactive entry (`@qauth-labs/ui/interactive`), since its pages
hydrate.
