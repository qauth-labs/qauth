# Account console

The signed-in person's own account: their profile, how they sign in, their sessions, their
security log, the apps connected to their account and, later, the agents they own (ADR-020 §1
and §3, ADR-019 Decision 5). Its first version (#573) built the app and the rules every request
meets; #684 signs people in, keeps their session on the server, and gives every section a home in
the shell. The sections themselves come with their issues (ACC-04 to ACC-12: #685 to #692, #698).

The console is a separate, replaceable client of public APIs, and a client of the realm it
serves (ADR-019 Decision 3), not of the operator realm. It authenticates with `private_key_jwt`,
so it holds its own client key, in a file, and no signing key or key of a realm. Its tokens stay
on its server (ADR-019 Decision 3): the browser holds an opaque session id. It calls the account
API (`/account/v1-rc.1` on the realm's origin) with the person's token as a Bearer token.

The app is a TanStack Start app that hydrates, on the developer portal's srvx entry
(`src/node-entry.ts`). It sets its own headers, so each answer carries a script nonce of its own
(ADR-020 §6, "Spike result": Start's hydration writes inline script).

## Pages

| Path              | What it shows                                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/signed-out`     | The signed-out page, with a button that starts the sign-in (`?failed=true`: after one that failed). With sign-in not set up (below) it says so and offers nothing. |
| `/`               | The overview: each section, with a line on what it holds.                                                                                                          |
| `/profile`        | Profile (#698).                                                                                                                                                    |
| `/security`       | Sign-in and security (#685): every way the person signs in, each with its status and an action, and the password change. See below.                                |
| `/security/…`     | The pages of the passkeys, the authenticator app and the recovery codes (`passkeys`, `authenticator-app`, `recovery-codes`), empty until #686 and #687 fill them.  |
| `/sessions`       | Sessions (#688): where the person is signed in, the end of one session, and sign out everywhere. See below.                                                        |
| `/security-log`   | Security log (#689).                                                                                                                                               |
| `/connected-apps` | Connected apps (#691).                                                                                                                                             |

Each section shows its empty state until its issue fills it. A section route renders its loading
state while its loader runs and its error state (`libs/ui`'s `ErrorPage`, with the request's trace
id) when it fails, both inside the shell, so the navigation stays.

Every page under `src/routes/_signed-in` loads on the server alone (`src/server/console-data.ts`):
the layout route reads the person the session cookie names, and with no session, or one that
ended, it redirects (`307`) to `/signed-out`. The browser keeps what the server loaded and the
navigation's links load whole pages, so no loader runs in the browser and no token or API client
leaves the server.

The shell (`src/components/console-shell.tsx`), phone first, carries the navigation by section
(the current one marked `aria-current="page"`), the slot of the Authority Tree section, which its
beta fills (`authorityTree`), who is signed in, the sign-out form and the dark mode switch. Each
control is a native link or button: it works by keyboard alone and at 360 px.

Dark mode follows the system (`prefers-color-scheme`). The switch, a toggle button the page's
script shows, picks the other mode: the choice is kept in the browser's `localStorage`
(`qauth-ui-theme`), and `src/theme/theme.js`, a script file of the console's own origin, puts it
on the page before its first paint. A choice that matches the system is not kept.

A path no route matches gets the not-found page (`404`), and a page that fails gets the error page
(`500`). Both are `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too. A route whose guard or loader fails keeps its cause out of the page: the router writes only
an error with no message into the page's state for the browser, and the cause goes to the log
(`src/router.tsx`). Every page is `libs/ui`'s `AppShell`, phone first (ADR-020 §5, criterion 7).
The messages are `libs/ui/locales/en.json`'s `account.*`, English only.

## Sign-in and security

`/security` (`src/components/sign-in-methods.tsx`) reads the account API's
`account.signInMethods.get` on the server (`src/server/sign-in-methods.ts`) and shows each way the
person signs in, with its status and an action. It handles the four account states: password only,
with passkeys, with an authenticator app, and passkey only.

- **Password**, while the account has one: when it was last changed (a date in the reader's time
  zone once the page runs, in UTC in the server's render), and the change below. A passkey-only
  account has no password block: setting a first password is no account API operation.
- **Passkeys**: how many, with a link to their page. With none, where the realm offers passkeys
  (`passkeys.available`), the entry is an empty state that suggests adding one; where it does
  not, there is no entry.
- **Authenticator app**: on or off, with a link to its page.
- **Recovery codes**: how many are left, once the account has a passkey or an app.

The password change takes the current password and a new one. The realm's length rule
(`password.minLength` and `maxLength` of the read) stands under the new password before anything
is sent, and the form says first what a change ends: the person's sign-ins on other browsers and
devices, and every app's renewals (an access an app already holds runs out on its own). It is the
`password.change` action (below): a wrong current password is said under its field, and a refused
new password lists its reasons under it (`too_short`, `too_long`, `blocklisted`, `too_weak`,
`breached`; a reason the console does not know is left out), each field marked `aria-invalid` and
focused. Without JavaScript the form posts to the action route, which takes JSON alone, so a
password never reaches a URL.

A change ends every refresh-token family of the account, the console's own too (RFC 9700
§4.14.2). The action therefore renews the console's sign-in once it is done (below): the realm's
browser session, which the change kept, signs the browser in again without a page, and the page
then says the password is changed.

## Sessions

`/sessions` (`src/components/sessions.tsx`) reads the account API's `account.sessions.list` on the
server (`src/server/sessions.ts`), up to 100, the most recently used first, and lists each: its
device, read from its user agent, its approximate location (a region and its country, or Unknown,
from the realm's offline location database; never the address), when it signed in and when it
was last active (dates in the reader's time zone once the page runs, in UTC in the server's
render). The session this browser signed in through is marked "This session": the one the API
marks `current`, or, when the token names none (a refreshed access token carries no `sid`), the
one the console's own ID token named. Beyond 100, the page says only the most recent are shown.

None of the section's changes asks for a recent sign-in: they only take access away.

- **End session**, on every session but this browser's (whose sign-out is the header's): the
  `sessions.end` action, which takes a session id alone. The session leaves the list and the page
  says its device is signed out, or that it was already (`404`); the focus moves to what it says.
- **Sign out everywhere…** opens an alert dialog, which keeps the focus inside while it is open,
  cannot be closed while its change is on its way, and gives the focus back to the button when
  it closes. It opens afresh each time, with "Stay signed in on this browser" off.
  - Off, the `sessions.endAll` action ends every session, this browser's too, and every
    refresh-token family of the account. The page then posts the console's own sign-out, which
    goes through the realm's end-session endpoint to `/signed-out`.
  - On, the `sessions.endOthers` action keeps this browser's session, which the API finds by the
    token's `sid`: when the console's token names none, the action first renews the console's
    sign-in (below) so that its token does, and runs once the browser is back. The end ends the
    console's own refresh token too, so the console signs in again through the kept session, and
    the page says every other browser and device was signed out.

Apps that use the account are told of each end (back-channel logout) and can no longer renew
their access; an access an app already holds runs out on its own, which the page says.

## Sign-in and sessions

`src/server/console-auth.ts`, with `@qauth-labs/node`:

- `GET /auth/login` sends the browser to the realm's `/oauth/authorize` (PKCE S256, `state`,
  `nonce`, the scopes `openid qauth:account:read qauth:account:write`,
  `resource=urn:qauth:aud:account:v1-rc.1`). `?returnTo=<path>` is where the sign-in comes back to,
  a path of the console only. `?maxAge=<seconds>` (a whole number up to 86400; anything else is
  ignored) asks the realm for a sign-in at most that old (`max_age`), which the account API asks
  of a change.
- `GET /auth/callback` redeems the code with a client assertion of the console's key, checks the
  ID token, and keeps the session in the store. The browser gets `__Host-qauth-session`
  (`HttpOnly`, `Secure`, `SameSite=Lax`; plain `qauth-session` on a loopback `http` origin)
  holding the session's id. A sign-in that replaces a session of the same browser revokes the old
  session's refresh token. A sign-in that fails lands on `/signed-out?failed=true`.
- `POST /auth/logout`, from the console's own pages with the session's check value
  (`csrf`, an HMAC of the session id under the session secret), revokes the refresh token, drops
  the session and sends the browser to the realm's end-session endpoint, which sends it back to
  `/signed-out`.

A post comes from the console's own pages when the browser's `Sec-Fetch-Site` says `same-origin`,
or, from a browser that sends none, its `Origin` is the console's: the rule the auth server keeps
for its own pages (ADR-019 Decision 6). `Sec-Fetch-Site` decides alone because a form post from a
page with no referrer, as the console's are, carries `Origin: null`.

A session lives eight hours; its access token is refreshed as it runs out. The store is this
process's memory, so several instances of the console need sticky sessions.

## Account actions and the fresh sign-in

`POST /actions/account` (`src/server/account-actions.ts`) runs a change of a section for the
signed-in person, and only the changes the sections register (`src/server/actions.ts`:
`password.change`, `sessions.end`, `sessions.endOthers` and `sessions.endAll` so far): it is no
proxy to the account API. It takes JSON of 64 KiB at most, from the
console's own pages, with the check value:

- `{ "action": "run", "name": "<action>", "input": … }` runs the action. When the account API
  answers the fresh-authentication challenge (`401 insufficient_user_authentication` with
  `max_age`), the console keeps the action for that person, for ten minutes and one use (ten per
  person at most), and answers `{ "kind": "signInAgain", "url": … }`: the console's sign-in with
  that `maxAge`, coming back to the page with `?resume=<id>`. An input larger than 8 KiB as JSON
  is refused (`413`), before the action runs.
- `{ "action": "resume", "id": "…" }` runs the kept action once, back on the page after the new
  sign-in: the shell does it (`src/components/account-action.tsx`). An id that is unknown,
  expired, used or another person's answers `closed`.

An action that needs a token from a new sign-in before it changes anything (`sessions.endOthers`,
whose token must name this browser's session) throws `SignInRenewalNeeded`: the console keeps it
as it keeps a challenged one and answers `renewSignIn` with `?resume=<id>`, the console's sign-in
with no `maxAge`, and the resume runs it. A resumed run that needs one again is refused
(`409 sign_in_not_renewed`), never sent round again.

An action that ends the console's own refresh token (`renewsSignIn`, the password change and
`sessions.endOthers`) does
not answer `done` at once: the console keeps the result for that person, for ten minutes and one
read, and answers `{ "kind": "renewSignIn", "url": … }`, the console's sign-in with no `maxAge`,
coming back to the page with `?renewed=<id>`. The page follows it at once, and so does the shell
when a resumed action answers it; back on the page, the resume answers the kept result. The
action's input (the passwords) is not kept past the action. A result that is gone by then (past its
ten minutes, or kept by another instance of the console) is no change "not made": the change ran
before the sign-in, so the shell says it may have been made and to check the page.

A kept action holds its input, the passwords of a password change among them, in the console's
memory while its sign-in is on its way: past its ten minutes it is cleared within a minute, whether
or not anything else is kept or run.

It answers `done` with the action's name and the API's data, `signedOut` when the account API no
longer takes the session's token (any other `401`), `refused` with `502 account_api_unavailable`
when the API cannot be reached (logged), and `refused` with the API's status, code, trace id and,
for `weak_password`, its `reasons` otherwise, with the action's `name`. A
body that is not a JSON object is refused `400` before its check value is read.
`useAccountAction` is the browser side.

In the browser, a refusal the shell's resume reads goes to the page whose form started the action
when that page claims it (`useResumedRefusal`): the password change says a wrong or refused password
under its field, as for its own post, and the shell says nothing of it. A refusal that may have come
after the change reached the account (`account_api_unavailable`, the page's own
`account_console_unreachable`, or a `5xx` with no problem of the API's, such as a proxy's timeout)
never says the change was not made: it says it may have been, and to reload the page and check.

## Request rules

`src/server/handler.ts`, in this order:

1. A body declared larger than 1 MiB (`Content-Length`) gets `413`, and the connection closes.
2. A `POST` is taken at `/auth/logout` and `/actions/account` alone; any other method but `GET`
   and `HEAD` gets `405`.
3. `GET /health` answers `200`, for the container's health check.
4. `/assets/*` is the client build, each file named by a hash of its content and served
   `max-age=31536000, immutable`; a missing one is a `404` page with `no-store`.
5. A path under `/_serverFn` gets the `404` page: Start's endpoint for server functions is never
   reached.
6. `GET /auth/login` and `GET /auth/callback` (a `404` page with sign-in not set up). A browser
   address starts 20 sign-ins a minute at most (`src/server/sign-in-limit.ts`; an IPv6 address
   counts by its /64), then gets `429` with `Retry-After`: each start keeps a pending login in a
   store that holds 10 000, so a client that starts them without end cannot push other people's
   out. The address is the TCP peer, or the `X-Forwarded-For` of a proxy named in
   `ACCOUNT_CONSOLE_TRUST_PROXY`.
7. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

Every answer carries these headers (`src/server/headers.ts`), whichever rule gave it:

| Header                    | Value                                                                                                                                                                                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self' 'nonce-<new for each answer>'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self' <realm origin>; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy`         | `no-referrer`                                                                                                                                                                                                                               |
| `X-Content-Type-Options`  | `nosniff`                                                                                                                                                                                                                                   |

`form-action` names the realm's origin when sign-in is set up and the realm is on another origin:
Chromium and WebKit apply it to the redirects that follow a form submission too, and the sign-out
post goes on to the realm's end-session endpoint, the signed-out page's sign-in form to its
`/oauth/authorize`.

Start writes the nonce on every inline script it renders (the router's state and the hydration)
and in a `<meta property="csp-nonce">`, where the router reads it in the browser. No answer is
stored by a cache, so no nonce is ever served twice.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                          | Default           | What it does                                                                                                                                                                                                                                                                    |
| --------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ACCOUNT_CONSOLE_SESSION_SECRET`  | required          | The console's own session secret, 32 characters or more (`openssl rand -base64 48`). It keys the check value of the console's posts.                                                                                                                                            |
| `ACCOUNT_CONSOLE_ISSUER`          | sign-in           | The issuer of the realm the console serves, exactly as its discovery document names it. `https`, or `http` on a loopback host. The account API is `/account/v1-rc.1` on its origin.                                                                                             |
| `ACCOUNT_CONSOLE_CLIENT_KEY_FILE` | sign-in           | A file holding the console client's private JWK (EC, OKP or RSA) with the `alg` it signs with (`ES256`, `EdDSA`, `PS256`, …; a key Node or jose exports has none, so add it), whose public half the client's registration holds. Mount it as a secret, readable by the console. |
| `ACCOUNT_CONSOLE_URL`             | sign-in           | The console's public origin, with no path. The client's redirect URI is `<origin>/auth/callback` and its post-logout redirect URI `<origin>/signed-out`, and a post must come from this origin.                                                                                 |
| `ACCOUNT_CONSOLE_CLIENT_ID`       | `account-console` | The console's client id at the realm.                                                                                                                                                                                                                                           |
| `ACCOUNT_CONSOLE_TRUST_PROXY`     | none              | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused.                                                                                                                       |
| `PORT`, `HOST`                    | `3000`, every IP  | Where the server listens.                                                                                                                                                                                                                                                       |

The three sign-in settings are given together or not at all. With none of them the console
starts with sign-in not set up: it signs nobody in, and its signed-out page says so. An invalid
or missing setting stops the server before it listens. `src/environment.test.ts` reads every use
of the environment in the app's code and fails if it finds another variable, or one whose name
says it holds a key other than the client key's file.

The console's client is a client of the realm the issuer names, with `token_endpoint_auth_method`
`private_key_jwt`, the public JWK, the redirect and post-logout redirect URIs above, the grant
types `authorization_code` and `refresh_token`, PKCE, the first-party profile `web_redirect`, the
audience `urn:qauth:aud:account:v1-rc.1` and the scopes `openid`, `qauth:account:read` and
`qauth:account:write`. The audience and the scopes are QAuth's reserved values, which only an
operator gives a client. The migration runner writes that row from the console's public keys
(`ACCOUNT_CONSOLE_CLIENT_JWKS_URI` or `ACCOUNT_CONSOLE_CLIENT_JWKS`, with `ACCOUNT_CONSOLE_URL`
and `ACCOUNT_CONSOLE_CLIENT_ID`, in the realm `ACCOUNT_CONSOLE_REALM`, by default the default
realm): see the docs site's Docker guide, "The account console's client". The seed manifest can
write it as a `clients` entry instead.

## Run, build, check

```bash
pnpm nx build account-console        # dist/apps/account-console: server/index.mjs and public/
ACCOUNT_CONSOLE_SESSION_SECRET="$(openssl rand -base64 48)" pnpm nx start account-console
pnpm nx test account-console         # the routes, sign-in, sessions and actions, against a fake realm
pnpm nx lint account-console
pnpm nx ui-checks account-console    # axe, keyboard, phone, links and visual (apps/ui-checks)
```

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler (`src/testing/render.ts`). A parser reads every page they render: each script
carries the answer's nonce, and nothing is inline style or of another origin. The signed-in
tests (`src/console.test.ts`) sign in to a fake realm (`src/testing/fake-account-realm.ts`)
through the node SDK as it ships: its token endpoint checks the client assertion and PKCE, and
its account API refuses a call without the token and answers a change with the
fresh-authentication challenge when the sign-in is older than five minutes. They cover the
sign-in, the pages, the tokens kept out of every page, script, cookie and action answer,
sign-out and the challenge through to the repeated action. The realm signs the person in at
once: the sign-in ceremony is the realm's, and its own suites test it.

The browser checks build the app in the checks' mode (`vite build --mode checks`, where
`?state=loading` and `?state=error` show a section's other states; a production build drops
that code) and serve it with `checks/serve.mts`: the console signed in to the fake realm, behind
a front that sends that session's cookie. CI's `console-smoke` job builds the image and checks
its answers.

In `docker-compose.yml` the `account-console` service sits behind the `consoles` profile, on port 3003:
set `ACCOUNT_CONSOLE_SESSION_SECRET` in `.env`, then `docker compose --profile consoles up -d account-console`.
It starts with sign-in not set up until the sign-in settings are given too.
Without a service name the command starts both consoles, and the other one needs its own secret.

## Imports

The console imports `libs/ui` and the published SDK `@qauth-labs/node` (sign-in, sessions and
the account API's calls), as any client of QAuth would: the Nx tag `type:console` allows
`scope:ui` and `scope:sdk`, and no server library. It may use the interactive entry
(`@qauth-labs/ui/interactive`), since its pages hydrate.
