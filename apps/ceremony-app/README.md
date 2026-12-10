# Reference ceremony app

The sign-in pages of a realm, under `/ui/` of the realm origin (ADR-019 Decisions 5 and 6,
ADR-020 §1 and §6). This is its first version (#571): the app, its two pages and the rules every
request meets. The sign-in screens come with the epic #584.

The app is a TanStack Start app that **renders on the server only**: no hydration, no framework
script and no inline script, so the proxy's `script-src 'self'` holds (ADR-020 §6, "Spike
result"). Its server is the developer portal's srvx entry (`src/node-entry.ts`).

It holds no secret and no key. It reads each step from the Interaction API with the interaction id
alone; the browser posts every answer to the auth server itself.

## Pages

| Path                   | What it shows                                                                                                                                                                                                                                                                |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/ui/interaction/{id}` | The start page: the current step of the interaction, read with the id of its path and nothing else. `return_to`, `redirect_uri`, `client_id` and every other parameter are ignored. An ended interaction (`410`), a rate limit (`429`) or an API failure gets an error page. |
| `/ui/error`            | The error page a realm may name in `ceremonyApp.errorPage`: a general message and the `trace_id` the auth server sent, as text. Nothing in its query becomes a link or a redirect.                                                                                           |

Every error page is `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too.

Each page is shown in the request's language: the first language of its `Accept-Language` the app
has installed, else English (`@qauth-labs/ui/i18n`). No cookie and no query parameter chooses it.
The document's `lang` and `dir` name it, and every text comes from the catalog,
`libs/ui/locales/en.json`. 1.0 installs English alone.

## Request rules

`src/server/handler.ts`, in this order:

1. A request that carries a `__Host-qauth_*` cookie gets a `400` error page and a log line (the
   cookie's name, never its value). The proxy strips QAuth's cookies from `/ui/*`; one that reaches
   the app means the proxy in front of it does not.
2. A body declared larger than 1 MiB (`Content-Length`) gets `413`, and the connection closes. The
   app reads no request body: one with no declared length is never read, so a `POST` gets `405`
   and a `GET`'s body is discarded unread, within the request time limit below.
3. Any method but `GET` and `HEAD` gets `405`.
4. `GET /health` answers `200`, outside `/ui/`, for the container's health check.
5. A path outside `/ui/` gets `404`.
6. `/ui/assets/*` is the client build, each file named by a hash of its content and served
   `public, max-age=31536000, immutable`; a missing one is a `404` page with `no-store`.
7. A path under `/ui/_serverFn` gets the `404` page: the app has no server function, and Start's
   endpoint for them is never reached.
8. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                 | Default          | What it does                                                                                                                                              |
| ------------------------ | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INTERACTION_API_URL`    | required         | The origin the pages read each step from, such as the realm's public origin. An `http` or `https` origin with no path, credentials, query or fragment.    |
| `CEREMONY_TRUST_PROXY`   | none             | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused. |
| `CEREMONY_PSEUDO_LOCALE` | `off`            | `on` installs the test locale `en-XA` (English accented and 30% longer) beside English, for the browser checks. Any other value is refused.               |
| `PORT`, `HOST`           | `3000`, every IP | Where the server listens.                                                                                                                                 |

An invalid setting stops the server before it listens.

The auth server answers a step read only on a realm's **primary host**: the Interaction API is on
its browser surface, and an endpoint host (`DEFAULT_REALM_ENDPOINT_HOSTS`) is refused with `421`.
So `INTERACTION_API_URL` names one realm. Reading each realm's steps on its own host, the step-read
limit per browser that the topology asks of the app's server, and `CEREMONY_APP_PEERS` come with
the app on the Interaction API (#618).

## Run, build, check

```bash
pnpm nx build ceremony-app          # dist/apps/ceremony-app: server/index.mjs and public/
INTERACTION_API_URL=http://127.0.0.1:3000 pnpm nx start ceremony-app
pnpm nx test ceremony-app           # the routes and loaders, rendered behind the request handler
pnpm nx lint ceremony-app
pnpm nx ui-checks ceremony-app      # axe, keyboard, phone, links, visual, no-js and size (apps/ui-checks)
```

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler, with a stub `fetch` for the Interaction API (`src/testing/render.ts`). A parser
reads every page they render and finds no inline script or style and no URL of another origin.

The browser checks build the app and serve it with `checks/serve.mts`: a front that sets the
reference proxy's `/ui/` headers (the policy is read from `deploy/reference/proxy/qauth/realm.conf`)
and a stub Interaction API (`checks/interaction-stub.mts`). CI's `ceremony-smoke` job builds the
image and checks its answers against the same stub.

Its pages are ceremony pages to the checks (ADR-020 §5 criterion 5, #572): each is opened with
JavaScript off, each flow in `apps/ui-checks/flows/` is run so, and each is held to its budget in
`apps/ui-checks/size-budget.json`. A screen registers its page, its flow and its budget there in
the pull request that builds it (`apps/ui-checks/README.md`, "Ceremony pages").

## Imports

The app imports the **static entry** of `libs/ui` only (`@qauth-labs/ui`), never
`@qauth-labs/ui/interactive`, whose React Aria components need hydration. The Nx tag
`type:ceremony` keeps the app to the `scope:ui` and `scope:shared` libraries and off the React Aria
packages; the Oxlint rule `qauth/ui-static-entry` refuses the interactive entry's module paths,
which a tag rule cannot tell from the static one.

`src/contract.ts` writes out the few contract names the server needs, so its bundle does not carry
`@qauth-labs/shared-interaction-contract`; `src/contract.test.ts` holds them equal.
