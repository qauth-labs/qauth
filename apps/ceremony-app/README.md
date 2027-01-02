# Reference ceremony app

The sign-in pages of a realm, under `/ui/` of the realm origin (ADR-019 Decisions 5 and 6,
ADR-020 §1 and §6). The app (#571) on the Interaction API (#618): it reads the current step on
the server, renders the screen registered for it in the realm's page shell, and its forms post
straight to the auth server. The sign-in screens come with the epic #584, each in the pull request
that builds it (see "Screens" below).

The app is a TanStack Start app that **renders on the server only**: no hydration, no framework
script and no inline script, so the proxy's `script-src 'self'` holds (ADR-020 §6, "Spike
result"). Its server is the developer portal's srvx entry (`src/node-entry.ts`).

It holds no secret and no key. It reads each step from the Interaction API with the interaction id
alone; the browser posts every answer to the auth server itself.

## Pages

| Path                   | What it shows                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/ui/interaction/{id}` | The start page: the current step of the interaction, read with the id of its path and nothing else, shown by the screen registered for it. `return_to`, `redirect_uri`, `client_id` and every other parameter are ignored. A step with no screen gets the error page (`200`, and a log line naming the step); an ended interaction (`410`), a rate limit (`429`, the auth server's or the app's own, below) or an API failure gets an error page. |
| `/ui/error`            | The error page a realm may name in `ceremonyApp.errorPage`: the page its `code` and facts name (below), and the `trace_id` the auth server sent, as text. Nothing in its query becomes a link, a form or a redirect.                                                                                                                                                                                                                              |
| `/ui/admin-enrolment`  | The page the break-glass CLI's enrolment link opens ([#622]): its script takes the token from the fragment (`#token=…`) and out of the address bar, and posts it as a form to the auth server's `POST /auth/admin-enrolment` only when the person presses Continue. The page reads no interaction and shows nothing of its query; without JavaScript it says it needs it.                                                                         |
| `/ui/challenge/`       | The hosted bot challenge's frame ([#1021]), served on the challenge host alone: an empty document whose script renders a hosted provider's widget and hands its token to the page that frames it (below). The same for every request, with no interaction in it.                                                                                                                                                                                  |

Every error page is `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too.

### The page shell

Every page is drawn in `CeremonyShell` (`src/components/ceremony-shell.tsx`), from the step read's
brand block (`src/brand.ts`) when the page has one and from the app's defaults otherwise:

- the realm's logo, with its name as the text alternative, or its name as text. A logo is shown
  only from the page's own host, written as a path, since the proxy allows images of the realm
  origin alone (`img-src 'self'`); a light logo and, when dark mode is on, a dark one;
- its footer notice, and its terms, privacy and help links (`http` and `https` only);
- its sign-in heading (`strings.title`), in place of "Sign in" on the first page of a sign-in. A
  page's other headings, such as "Sign in again", say what the page is for and stay, and so does the
  browser tab's title, which is a message;
- the realm's strings in the first of the interaction's `uiLocales` it has strings for, then in
  the page's own language; strings in a language other than the page's carry it in `lang`, with
  `dir="auto"`;
- dark mode: a page follows the system's colour scheme, and a switch at its foot changes it by
  hand. The switch is a button the script `src/enhance/theme.js` shows and drives, the one script
  every page loads, a file under `/ui/assets/` named in the head; it keeps the choice in the
  browser's localStorage, never in a cookie. Without JavaScript the switch stays hidden and the
  page follows the system. On the pages of a step read, a realm with `darkMode: disabled` gets
  `data-theme="light"` on `<html>` and no switch. A page with no step read (the error page, an
  ended or rate-limited interaction, a refused request) cannot know the realm: it follows the
  system and offers the switch;
- the brand's primary colour of each mode, on buttons, links and text buttons. The policy allows
  no inline style, so the page links a stylesheet of the realm origin whose path holds the
  colours, `/ui/brand/<light>-<dark>.css` (six hex digits each, or `default`), and the server
  makes it from the path alone (`src/server/brand-stylesheet.ts`, with `applyBrand` of
  `libs/ui`). Links take the colour, or the nearest shade of it that keeps WCAG 2.2 AA contrast on
  the page; a mode whose colour cannot keep the contrast of a button's text keeps the app's own;
  a realm with dark mode off has no dark colour;
- the contract's `system` font, the platform's interface font. The brand's page background and
  the other fonts of the contract's list are not applied yet.

Each page is shown in the language the person chose for the interaction, when the app has it
installed: the step read returns that choice as `chosenLocale` (#1365). Else, and on a page
without an interaction, it is the request's language: the first language of its `Accept-Language`
the app has installed, else English (`@qauth-labs/ui/i18n`). No cookie and no query parameter
chooses it. The document's `lang` and `dir` name it, and every text comes from the catalog,
`libs/ui/locales/en.json`. 1.0 installs English alone.

A realm may write its own text for a message of the page (#1599): the step read carries them in
`textOverrides`, by locale and message key, and `src/text-overrides.ts` takes those of the page's
own locale, for the page and for its `<title>`. `libs/ui` formats one as the message it replaces and
shows the catalog's own where it cannot: a text that is not valid ICU MessageFormat, names a value
the message has none of, or lacks one of the message's tags. The consent, sign-out, approval and
device confirmation pages take none, whatever the read carries, and a page with no step read has none.

Once the app has more than one locale installed, a step's page draws the language picker below the
realm's links: a form with a button per installed language, which posts the chosen one with the
step's CSRF value to the Interaction API (`POST /interaction/v1-rc.0/{id}/locale`,
`interactions.locale.set`). The auth server keeps it on the interaction and answers `303` back to
the page, which the next step read shows in it, as every later step of the same interaction. A new
interaction starts from `Accept-Language` again. With one locale installed, as in 1.0, no picker
and no form is drawn. An error page has no interaction to keep a choice on, and no picker; nor has
the page of a new set of recovery codes, which shows them once, so reloading it in another
language would lose them.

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
8. `/ui/brand/<light>-<dark>.css` is the stylesheet of a realm's brand colours, made from the path
   alone, `no-store`.
9. `/ui/challenge/` is the hosted bot challenge's frame (`src/server/challenge-frame.ts`), answered
   to a frame's load alone (`Sec-Fetch-Dest: iframe`, or none), `no-store`. It reads no step.
10. A page answers a navigation only: a request whose `Sec-Fetch-Dest` names anything but `document`
    (an image, a frame or a fetch, which another site can make a browser send) gets `400` and no
    page, so it spends none of the browser's step reads. A browser that sends no `Sec-Fetch-Dest` is
    answered as a navigation.
11. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

The start page's loader counts each step read it would send against the browser's **step-read
limit** (`src/server/step-read-limit.ts`; ADR-019 Decision 6, amended by #982): 60 reads a minute
per browser address. A page another site opened (`Sec-Fetch-Site` `cross-site` or `same-site`)
counts apart, 60 a minute too, so no site can spend the person's own reads; past that count the
page (`429`) links to itself, and the person goes on with a click. Past the person's own, the browser gets the rate-limited page (`429`, `Retry-After`) and the
auth server gets no read; the first refusal of each minute is logged. An id that is not an
interaction id is answered without a read, and not counted. The counts are in the process's
memory, at most 10,000 addresses, the oldest dropped first; each replica counts its own.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                    | Default          | What it does                                                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------- | ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INTERACTION_API_URL`       | required         | The origin the pages read each step from, such as the realm's public origin. An `http` or `https` origin with no path, credentials, query or fragment.                                                                                                                                                                                                                                                      |
| `CEREMONY_TRUST_PROXY`      | none             | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused. Name the proxy in front of the app: otherwise every browser has the proxy's address, and they share one step-read limit. With none, the server logs a warning when it starts; `docker-compose.yml` names the `proxy` and `realm-origin` services. |
| `CEREMONY_PSEUDO_LOCALE`    | `off`            | `on` installs the test locale `en-XA` (English accented and 30% longer) beside English, for the browser checks. Any other value is refused.                                                                                                                                                                                                                                                                 |
| `CEREMONY_CHALLENGE_ORIGIN` | none             | The origin of the challenge host a hosted bot challenge runs on ([#1021]), such as `https://challenge.example.com`: never a realm host. Set it only when the auth server runs `BOT_CHALLENGE_PROVIDER=hosted` and the proxy serves that host. An `http` or `https` origin with no path, credentials, query or fragment. Without it, a hosted challenge shows its error state.                               |
| `PORT`, `HOST`              | `3000`, every IP | Where the server listens.                                                                                                                                                                                                                                                                                                                                                                                   |

An invalid setting stops the server before it listens. `src/server/config.ts` is the one place the
app reads the environment, and its test holds the list above to the auth server's address and how
the app listens: no name that reads as a secret, a key or a credential.

The auth server answers a step read only on a realm's **primary host**: the Interaction API is on
its browser surface, and an endpoint host (`DEFAULT_REALM_ENDPOINT_HOSTS`) is refused with `421`.
So `INTERACTION_API_URL` names one realm; reading each realm's steps on its own host is not done
yet. The auth server's `CEREMONY_APP_PEERS` names the app's server, so that its reads count per
interaction and not against one address; `docker-compose.yml` sets it.

## Run, build, check

```bash
pnpm nx build ceremony-app          # dist/apps/ceremony-app: server/index.mjs and public/
INTERACTION_API_URL=http://127.0.0.1:3000 pnpm nx start ceremony-app
INTERACTION_API_URL=http://127.0.0.1:3000 pnpm nx dev ceremony-app   # Vite, reloading on change
pnpm nx test ceremony-app           # the routes and loaders, rendered behind the request handler
pnpm nx lint ceremony-app
pnpm nx ui-checks ceremony-app      # axe, keyboard, phone, links, no-js, size and csp (apps/ui-checks)
```

The dev server runs the same request handler as the built server around its pages
(`src/server.tsx`). Vite answers its own files (`/ui/@vite/`, `/ui/@fs/`, the sources) before that
handler, so they meet none of its rules, and `CEREMONY_TRUST_PROXY` is the built server's setting
alone: in dev every browser shares one step-read limit. In Compose,
`docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch` runs it as the
`ceremony-app` service (`Dockerfile.dev`), synced with the checkout. The pages' forms post to the
auth server on the page's own origin, so a sign-in runs on the realm origin,
`http://localhost:3000` (the `realm-origin` service), or through the reference proxy
(`--profile proxy`) on a realm host of your own. Both send the pages to this app by the
`location ^~ /ui/` in `deploy/reference/proxy/qauth/realm.conf`. The proxy keeps the realm's own `Host`, and Vite's dev
server answers only `localhost` and IP addresses unless told more: name the realm hosts of the
proxy's `server_name` in `CEREMONY_DEV_ALLOWED_HOSTS` (comma-separated), which the service passes
to Vite as its additional allowed hosts.

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler, with a stub `fetch` for the Interaction API (`src/testing/render.ts`). A parser
reads every page they render and finds no inline script or style and no URL of another origin.

The browser checks build the app and serve it with `checks/serve.mts`: a front that sets the
reference proxy's `/ui/` headers (the policy is read from `deploy/reference/proxy/qauth/realm.conf`)
and serves the realm's logos, and a stub Interaction API (`checks/interaction-stub.mts`) with the
interactions of a branded realm the checks open: the sign-in screens' steps and states, one in a
realm with dark mode off, one at a step no app has a screen for, the consent's clients
(verified, unverified, a homograph host on a shared-hosting suffix, an AI agent, a federation
client), the sign-up screens' steps and states (a registration, an account's verification,
the new password's refusals, the bot challenge), and the password reset's and the forced
update's (#645: the reset's start, its code for a known, an unknown, a passkey and a TOTP
account, the factor page, a listed password's update and each cause the update may name), and
the TOTP screens' (#654: a sign-in's code, the required set-up and its QR read, which answers
the auth server's image of the stub's key, `checks/totp-qr-code.svg`), and the wallet screens'
(#620: the sign-in and the link, the wait on another device, whose QR read answers
`checks/wallet-qr-code.svg`, and on this one, and every way each ends), and
the upstream providers' (#639, #670: the buttons, each error, and
the link with each reason it is refused). The `csp` suite loads every page under that policy and
fails on any violation the browser reports. CI's `ceremony-smoke` job builds the image and checks
its answers against the same stub.

Its pages are ceremony pages to the checks (ADR-020 §5 criterion 5, #572): each is opened with
JavaScript off, each flow in `apps/ui-checks/flows/` is run so, and each is held to its budget in
`apps/ui-checks/size-budget.json`. A screen registers its page, its flow and its budget there in
the pull request that builds it (`apps/ui-checks/README.md`, "Ceremony pages").

## Screens

A screen shows one step: a component in `src/screens/`, registered by its full step name in
`src/screens/registry.ts`, which renders inside the page shell. Its form is `StepForm`
(`src/components/step-form.tsx`): a plain `POST` to `/interaction/v1-rc.0/{id}/answer`,
`application/x-www-form-urlencoded`, with the step's name and its CSRF value from the step read as
hidden inputs; `CancelForm` posts the cancel. It works with JavaScript off. A screen that needs
script (a passkey, the wallet's QR code, the bot challenge) names its own file from
`src/enhance/` the way `src/enhance/scripts.ts` names the theme switch's: `?url`, so it is a file
of the realm origin; `src/screens/page-scripts.ts` says which step's page names which file.
The pull request that adds a screen adds its graph (ADR-021), and its page, flow and budget in
`apps/ui-checks`.

The state gallery is the app's pages in `apps/ui-checks/pages.json`, which CI's `ui-checks` job
opens in a browser against the stub Interaction API. `src/gallery.test.ts` holds it complete
([#709]): every step the Interaction API serves, with each of its errors, and every error page
below has a state there, so a contract that grows fails the test until the state is added. Only the
page for a request that carries a QAuth cookie is not in it, since the proxy strips the cookie.
`src/screens/registry.test.ts` holds the registry itself to the contract: a step has a screen, or is
one of the path markers (`register`, `sign_in`, `add_account`), which are never the current step.

### Sign-in ([#619])

The identifier and password steps (`src/screens/sign-in/`), whose UI graph is
`graphs/flows/core/sign-in/ui.yaml`:

- **Identifier**: one field, `login_hint`, `autocomplete="username webauthn"`. "Create account"
  (`register`), "Forgot password?" (`password_reset`), "I have an account" (`sign_in`) and "Use
  another account" (`add_account`) are shown only while the step read offers them.
- **Password**: the password (`autocomplete="current-password"`, pasting allowed), and an unnamed,
  hidden `autocomplete="username"` input that tells a password manager which account it is for.
  "Not you? Sign out" is the `identifier` step offered beside it: the account switch, which signs
  the browser out of the account the page shows. A wrong password shows `invalid_credentials`,
  the same message for any account, with the trace id.
- **Re-authentication**: a read that offers `add_account` is a sign-in the app asked for again, and
  the screens show their own heading and lead. Every screen that shows "Not you? Sign out" then shows
  "Use another account" too (`AddAccountForm`), which ends no session.
- **Try another way**: each sign-in method the read offers beside the step, in its order (the
  strongest first), as a disclosure that holds the method's own form. A method is listed only once
  this app has its form (`METHOD_FORMS` in `another-way.tsx`): a passkey ([#652]), the password, a
  recovery code ([#650]) and a TOTP code ([#645]). The passkey's entry needs JavaScript: it is
  drawn hidden, and the passkey script shows it where the browser has WebAuthn. The password is
  never listed beside the identifier step, whose transaction holds no address for it yet.
- **Slots**: `wallet`, `upstream` and `passkey` (`slots.tsx`). The `passkey` slot holds the
  passkey control ([#652]), `wallet` "Sign in with your wallet" ([#620]) and `upstream` a button for
  each upstream identity provider ([#639]).

Everything on these pages comes from the step read, which holds no personal data, so a known and
an unknown account get the same markup. Their script, `src/enhance/sign-in.js` (loaded on these two
steps' pages and the consent's only), reads the personal read to fill in the request's `login_hint` and the account
the password page names, and sends the two credential forms as JSON once: a throttled answer
(`429`) shows the wait its `Retry-After` names, and a `503` or no answer the unavailable message,
both keeping what was typed. A JSON answer that starts the sign-in again returns its notice
(#1081) instead of leaving it in the next read, so the identifier page holds each notice hidden and
the script shows the one the answer named after the reload. Without JavaScript the forms post as plain HTML forms, the page does
not say who is signing in, and a throttled or unavailable answer comes back to the same step with
`303` ([#1369]): the step read carries the refusal once as its notice, and the page shows the same
message above the step, the wait in its own language. The address typed on the first step is not
filled in again, since the step read carries no personal data (ADR-019).

### Sign-up and verification ([#644])

The steps of a registration ([#640]), of an account's verification after its first right password
([#638]) and the bot challenge ([#643]) (`src/screens/sign-up/`), whose UI graphs are
`graphs/flows/core/sign-up/ui.yaml` and `graphs/flows/core/account-verification/ui.yaml`:

- **Sign-up start**: the identifier screen, when the read offers `sign_in` beside it (a
  registration's address step, #1079): "Create your account", the address, a line that links the
  realm's terms of service (the brand block's `links.terms`, `http` or `https` only; 1.0 does
  nothing else with terms) and "I have an account". The engine offers it only while the realm and
  the client allow sign-up, which is off by default (ADR-017 Decision 8). A `prompt=create` they
  do not allow never reaches the app: `/oauth/authorize` answers the client with an OAuth error. A
  registration that started while they allowed it, and that the engine ended once they stopped,
  shows the app's error page. A registration that starts with a
  passkey (`webauthn_create` with `identifier` beside it, [#655]) shows the same start, with
  "Create account with a passkey" in the `passkey` slot above the address form ([#652]).
- **Email code**: "Check your email" and why the code was sent, by the read's `purpose` and
  `length` (eight digits at registration and recovery, six to verify an account after its
  password). The field is `otp`, `autocomplete="one-time-code"`, numeric, with that many digits.
  "Send a new code" posts the step with no code, which asks for a new one; the read's
  `resend_after` says when one is due, beside the button. A wrong code (`invalid_credentials`) and
  an expired one (`code_expired`) have their own messages. A new address and one an account holds
  get the same page: the engine answers both with the same step, and the page is drawn from it
  alone.
- **New password** (which [#645] reuses for the reset and the forced update): the length rule
  from the read's `min_length` and `max_length`, and after `password_rejected` the engine's
  `reasons` (`too_short`, `too_long`, `blocklisted`, `too_weak`), each in words. The page checks
  nothing itself: the field has no `minlength`, and its `maxlength` is the answer's own limit
  (256). The field is `autocomplete="new-password"`, beside an unnamed, hidden
  `autocomplete="username"` input for the password manager.
- **Bot challenge** (the `captcha` step): the built-in proof of work is solved by
  `src/enhance/challenge.js`, a file of the realm origin, so the proxy's `script-src 'self'`
  holds. It hashes `<challenge>:<nonce>` with Web Crypto until the digest has `difficulty` zero
  bits, puts the nonce in `captcha_token` and enables Continue, which is disabled in the page the
  server draws: without JavaScript, or where the script fails, nobody passes, and the page says
  why.
- **Hosted bot challenge** ([#1021], ADR-019 Decision 5): a hosted provider's script never runs on
  the realm origin, so no page where a password, a code or another secret is typed allows it. The
  `captcha` step's page frames `/ui/challenge/` on the challenge host
  (`CEREMONY_CHALLENGE_ORIGIN`), sandboxed with `allow-scripts allow-same-origin allow-popups`:
  the frame keeps the challenge host's origin, which the providers need, and can neither navigate
  the page nor post a form. A window it opens keeps the sandbox, so that window cannot navigate the
  page either. A challenge origin on the page's own host frames nothing: the step shows its error
  state. `src/enhance/hosted-challenge.js` sends
  the frame the provider's name, its site key and the page's theme, to the challenge host's origin
  alone; `src/enhance/challenge-frame.js` loads the provider's script there, renders its widget and
  sends back the token, which the page takes from that frame and origin alone, puts in
  `captcha_token`, and enables Continue. The frame renders `turnstile`
  (`https://challenges.cloudflare.com`) and `hcaptcha` (`https://hcaptcha.com`,
  `https://*.hcaptcha.com`), the names the auth server's `BOT_CHALLENGE_HOSTED_NAME` takes for
  them; another name, or no `CEREMONY_CHALLENGE_ORIGIN`, shows the error state. Both providers
  were checked in this frame, under the challenge host's policy, with their test keys: Turnstile
  refuses a frame sandboxed without `allow-same-origin` (an
  opaque origin), which is why the frame is on a host of its own rather than the realm's.

The code and new-password pages load the sign-in script, which names the address and the account
from the personal read and sends their forms as JSON once; the code page also loads
`src/enhance/resend.js`, which keeps "Send a new code" disabled until `resend_after` has passed.
Without JavaScript both forms post as plain HTML forms, and an early resend gets the same step
back with nothing mailed.

### Password reset and forced update ([#645])

A password reset ([#642]) and the forced update of a sign-in ([#635]) (`src/screens/reset/`, and
the sign-up screens' code and new-password pages), whose UI graphs are
`graphs/flows/core/password-reset/ui.yaml` and the sign-in's:

- **Forgot password?**: beside the password while the read offers `password_reset`, which it does
  only while the realm lets the client reset. The sign-in holds the address, so the code goes to
  it. A reset that starts with no address held (`password_reset` as the current step, such as the
  one the password-disabled notice's mailed link starts) shows "Reset your password": one address
  field, the identifier step's own form answering `password_reset`.
- **Code**: the email-code page with the purpose `recovery`. A reset offers no account switch, and
  its lead says a code went out only if an account uses the address, so a known and an unknown
  address get the same page and the same text. A forced update's code, after the sign-in proved
  the account, offers "Not you? Sign out" and says that the code went out.
- **Factor**: an account protected by more than its password is asked for its passkey
  (`webauthn_get`) or its authenticator app's code (`totp`, six digits, `autocomplete=
  "one-time-code"`), with a recovery code and its other factor under "Try another way" and never
  an email code (ADR-017 Decision 8). The registry shows this page only where the read offers no
  account switch beside the step, which a reset never does; a sign-in's passkey is the passkey
  screens' ([#652]), and a sign-in's TOTP the TOTP screens' ([#654]). The
  read does not say which flow
  a step is in, and the sign-ins that offer no switch (one no app started, and the fresh sign-in
  before a set-up or an upstream link) get this page too, so it says
  nothing that is the reset's alone and keeps the sign-in's title. Its passkey page also starts a
  sign-in where the realm allows only passkeys ([#1504]). The passkey's own control fills
  the page's `passkey` slot ([#652]), and the recovery code stays a plain form beside it; a passkey
  with no way beside it that this app draws (`METHOD_FORMS`) gets the passkey's own page, with
  "Cancel sign-in".
- **New password**: a reset's says, before the password is saved, that saving it signs the
  account out everywhere else, since the sign-in then goes on to the app with no page of this
  app's between. A forced update's says why it is due, from the read's `cause`: the password the
  person signed in with is on the breach list (`breached`), an admin asked (`admin`), or the person
  reported a sign-in that was not theirs (`user_report`); with no cause, that a new password is
  needed. Nothing on it skips the update: its only other action is "Not you? Sign out".

The reset's start, code and new-password pages are titled "Reset your password". Every page loads the sign-in script, and works
without it.

### Consent ([#630])

The consent step (`src/screens/consent/`), whose UI graph is `graphs/flows/core/consent/ui.yaml`,
drawn from the step read's typed client display (`client`) and the step's params alone (ADR-019
Decision 6, ADR-020 §3):

- **Who asks**: the client block's first text is the verified domain, in its ASCII (`xn--`) form,
  its registrable part highlighted only where the host ends in it at a label boundary, with a
  warning on a shared-hosting suffix, and, when the read carries it, a metadata-document client's
  whole client id URL under both, as text and never as a link ([#917]); or a federation client's
  entity id; or "Unverified app".
  Then where the answer goes: the redirect host, "this device" with a warning for a loopback
  redirect, or a native app's scheme; nothing for the device grant ([#661]), which sends no code.
  The name the client declared comes only after that, marked as given by the app, and the
  "New app" badge while the read says it applies, in one text for an app that registered itself and
  for one known by its URL, which did not ([#1870]). No logo: none is loaded from a URL a client
  supplied.
- **When Allow works**: `src/enhance/consent.js` keeps it `aria-disabled`, and ignores its press, until the page has been visible,
  with the focus, for a second, and again each time the page loses either. Deny never waits, and
  without JavaScript both work at once.
- **What it asks for**: each scope with its text (or its value), the realm's sensitive and
  dangerous flags as words, and where the tokens can be used: the resources the request named,
  then the operator's audience, or the app alone. An AI agent client is named as one in QAuth's
  words, with how long it may keep working.
- **The tree an agent's approval starts** ([#1714]), all of it, one item a line and never a count:
  how long it may work for both answers to "Remember this decision", how deep it may pass the access
  on, the code to compare with the agent's session, the agents it may start, which are not listed
  again where the tokens can be used, and every right under the systems that give it. What the agent
  says of itself comes last, in a box that says the app wrote it. A tree that continues one of before
  says so first.
- **The answer**: "Remember this decision", checked as the read's `remember_default` says, and Deny
  and Allow as two submit buttons of the same size in one plain form. "Not you? Sign out" and "Use
  another account" are shown while the read offers them.

Every value from the read is shown as text: a control, format or bidirectional character is written
out as `\u{…}`, so a name cannot reorder what is shown around it. A read without the step's params
shows the "cannot be shown" page.

### Sign-out ([#708])

The confirm step of an RP-initiated logout (`src/screens/logout/`), whose UI graph is
`graphs/flows/core/logout/ui.yaml`: "Sign out of this account?", with who asked under it, by the
domain the server verified for the app alone ("An app asked to sign you out." otherwise, and "A
sign-out was asked for on this browser." when the request named no app; the name an app gives
itself would stand alone here, so it is never shown). "Sign out", "Sign out of all accounts on
this browser" and "Stay signed in" are three submit buttons of one plain form. Its script
(`src/enhance/sign-out.js`) names the account from the personal read and hides "all accounts" when
the read lists one; without it the button stays, and on a browser with one account it signs out
that one.

### Account chooser ([#658])

The `select_account` step (`src/screens/select-account/`), for `prompt=select_account`, whose UI
graph is `graphs/flows/core/select-account/ui.yaml`: "Choose an account". Which accounts are signed
in on the browser is personal data, so the app's server never has it: its script
(`src/enhance/select-account.js`) reads the list with the flow cookie and draws a row for each.
Every form is still a plain HTML form that posts to the auth server.

- **A row** is the account, with whether this browser used it last, and "Sign out of this account".
  Pressing the account goes on with it, with no password. The sign-out ends that account's session
  in this browser and comes back to the page with the accounts left, or goes on to the sign-in when
  none is.
- **"Use another account"** starts the sign-in and ends no session. Without JavaScript the page says
  why it lists no account, and this button is what it offers.
- **No account left** (each was signed out in another tab): the script presses "Use another account"
  by itself.
- **Errors**: an account that is no longer signed in, a list that could not be loaded, with "Try
  again", and a sign-in that has ended.

### Device code ([#661])

The device authorization grant's `device_code` and `device_confirm` steps (`src/screens/device/`),
whose UI graph is `graphs/flows/core/device-grant/ui.yaml`. A device shows a short code and the
realm's `/device`; the auth server's `/device` leads here, and the consent ([#630]) always follows.
No page has the code in its URL, and nothing on them is ever sent by itself.

- **Enter the code from your device**: one field, with capitals asked for and no autocomplete. The
  server reads the letters alone, so case, spaces and the dash do not matter; what is no code at
  all, such as a digit or too few letters, the browser refuses before it counts as an attempt. The
  page's script (`src/enhance/device-code.js`) writes the code in its two groups as it is typed. A
  wrong, an expired and a used code get one message, and a throttled answer shows its wait.
- **Is this your device?**: the warning first, the code to compare, the app as the consent shows it,
  and where the request came from: when it started, its approximate location, network and user
  agent, each said to be unknown when the server knows nothing. All but the start time is personal
  data, so the app's server never has it: the script (`src/enhance/device-confirm.js`) draws it from
  the personal read and holds "Continue" back until it is on the page, and `src/enhance/consent.js`
  for a second more, as it holds "Allow". When that read failed,
  "Continue" stays held back and "Try again" loads the page anew, so nobody is led past the check by
  a read made to fail. Without JavaScript the page asks the person to look first, and a link shows
  the same as plain text (`…/device-details`). "Deny" and "Continue" are two buttons of the same
  size in one plain form.
- **How it ended** is the error page's `device_finished` (below).

### Recovery codes ([#650])

The `recovery_code` and `recovery_codes` steps (`src/screens/recovery/`), whose UI graph is
`graphs/flows/core/recovery-code/ui.yaml`:

- **Use a recovery code**: one field (`name="recovery_code"`, no autocomplete, no capitals or
  spelling fixes, shown as typed), the format under it, and what using a code does, said before it
  is sent: it works once, a mail says it was used, and a new second factor may be asked for next.
  A refused code says the same for every reason, with the trace id. It loads the sign-in script,
  which names the account and shows a throttled answer's wait. Its form (`RecoveryCodeForm`) is
  also a way under "Try another way", beside the sign-in's first step, where the code finds an
  account with no address whose passkey was lost ([#655]), and beside a second factor.
- **Save your recovery codes**: a new set, shown once. The server never reads the codes: the list
  is rendered empty and hidden, and the page's own script (`src/enhance/recovery-codes.js`, never
  the sign-in script, whose personal read would take them) reads them, which takes them, fills the
  list, and shows "Copy the codes" and "Print the codes" (`@media print` in `src/styles/app.css`
  prints the codes alone). "Download the codes" is a plain link to the Interaction API's file, so
  it works without JavaScript; with JavaScript it saves the codes the script read. Once a read took
  them, the step read says `shown` and the page draws no code and no download, but says they were
  shown, with "Cancel sign-in". The step ends only with its required checkbox, in the one form with
  "Continue". Leaving the page empties the list.

### Passkeys ([#652])

The `webauthn_get` and `webauthn_create` steps (`src/screens/passkey/`), whose UI graphs are
`graphs/flows/core/passkey/ui.yaml` and `graphs/flows/core/passkey-sign-up/ui.yaml`. A passkey
needs JavaScript, and the screens never choose its relying party: every passkey form carries the
engine's options as the read holds them (`data-options`), drawn on the server and hidden. The
passkey script, `src/enhance/passkey.js`, a file of the realm origin like every script here,
shows the forms where the browser has WebAuthn, runs the ceremony with those options (the user
entity and the passkeys to exclude come from the personal read, which the sign-in script hands on
as `window.qauthPersonal`), and sends the response, encoded as `PublicKeyCredential.toJSON()`
would, through the form as JSON. While the browser asks, the button says it is waiting; a
cancelled, timed-out or failed ceremony says so and what to do next, and the button tries again.
Without JavaScript or WebAuthn the forms stay hidden, a note says so where the page has nothing
else first, and the other ways stay: no passkey page is a dead end.

- **Passkey-first sign-in**: the engine's first response with no `login_hint`, the same for every
  account: "Use a passkey", then the address form, whose field (`autocomplete="username
  webauthn"`) lists the realm's passkeys in the browser's autofill (conditional mediation). The
  password follows the address. Without JavaScript the page is the identifier page. A realm that
  allows no password ([#1504]) offers no identifier step: the page then has no address form, and a
  note says what to do without a passkey. Where the read offers nothing but the passkey and a
  recovery code, it is the same read as an account's factor, and the factor page shows it.
- **The account's passkey**: after a password on a passkey-bound account, or after a recovery code
  bound a new passkey ([#655]): "Use your passkey", the account it is for (from the personal read)
  and "Not you? Sign out" where the read offers the switch, the other ways under "Try another
  way", and "Cancel sign-in" where the read offers none.
- **Enrolment**: offered after a sign-in (`optional`), "Add a passkey" with an optional name (at
  most 64 characters, sent as `nickname` beside the response) and "Not now", a plain form that
  declines it. Required (after a recovery code stood in for a lost passkey), "Create a new
  passkey", with no control that skips it and "Cancel sign-in" instead.
- **Passkey-only sign-up**: "Create account with a passkey" on the sign-up start ([#655]), which
  creates the account and goes on to its recovery codes. It has no address form beside it where
  the realm allows no password ([#1504]).

A refused passkey (`invalid_credentials`) says the same for every reason, with the trace id.

### Authenticator app ([#654])

The `totp` and `totp_setup` steps (`src/screens/totp/`), whose UI graph is
`graphs/flows/core/totp/ui.yaml`. The parameters are fixed (SHA-1, six digits, 30 seconds;
ADR-020 §3): no page offers a choice. Both pages load the sign-in script, and work without it.

- **Code**: after the first factor of an account that holds an authenticator app, "Enter the code
  from your authenticator app": six digits (`inputmode="numeric"`, `autocomplete="one-time-code"`),
  the account named from the personal read, "Not you? Sign out", and a recovery code under "Try
  another way" while the read offers it. The engine refuses a wrong code and one it accepted
  already alike ([#653]), so the message says what helps in both: enter the code the app shows
  now, and wait for the next after one just used. A throttled answer shows its wait where the
  script sent it. Where the read offers no account switch (a reset, a sign-in no app started)
  the step is the factor page above.
- **Set-up**: "Set up an authenticator app", which the engine asks for when the account needs a
  second factor it lacks, or when the person asked for one ([#844]); the read
  does not say which, so the page says what holds for both. No control skips it, only "Cancel",
  which ends the interaction. Its three parts are `TotpSetupPanel` (`setup-panel.tsx`), which the account console
  can draw around its own form: the QR code, the key as text, and the first code's field. This
  app's server never reads the secret (ADR-019 Decision 6): the QR code is an `<img>` of the
  Interaction API's QR read (`GET /interaction/v1-rc.0/{id}/qr-code`, an SVG the auth server
  draws from the step's `otpauth://` URI, with the flow cookie), so it shows without JavaScript;
  the key as text is personal data the sign-in script fills in, and without it "Show the key as
  text" is a plain link to the Interaction API's key read (`GET /interaction/v1-rc.0/{id}/totp-key`,
  the key alone as plain text, with the flow cookie), which the browser shows; `src/styles/app.css`
  hides the link once the script shows the key. The secret is in no URL. A refused first code keeps the same key; a valid one binds it, and a first enrolment
  goes on to its recovery codes.

### Wallet sign-in and wallet link ([#620])

The `wallet`, `wallet_link`, `wallet_presentation` and `wallet_result` steps
(`src/screens/wallet/`), whose UI graphs are `graphs/flows/federation/wallet-sign-in/ui.yaml` and
`graphs/flows/federation/wallet-link/ui.yaml`. The pages say what the auth server's own wallet
pages said; the federation beta redesigns them.

- **"Sign in with your wallet"** stands above the address on the first sign-in page and on the
  passkey-first page (the `wallet` slot of `src/screens/sign-in/slots.tsx`), only while the read
  offers the step: the auth server offers it when wallet federation is on, a verifier profile is
  selected, a credential type is set and the realm allows wallet sign-in ([#1504]).
- **Sign-in**: the account and where the wallet is, in one form with two buttons, "Scan with a
  wallet on another device" and "Use a wallet on this device". There is no wallet sign-in without
  naming the account (ADR-009 §1). "Sign in another way" goes back to the first page. Where the
  realm allows nothing else, this page is the first one, with no way back.
- **Link**: `/interaction/v1-rc.0/wallet/link` starts it for a signed-in person. It asks for no
  account and offers a wallet on this device alone (ADR-013).
- **The wait**: for another device, the Interaction API's QR code of the request (an `<img>`, as
  the authenticator app's); for this device, "Open my wallet". The link's address carries the
  request, so this app's server never holds it: `src/enhance/wallet.js` sets it from the personal
  read, and without JavaScript the page says the wallet cannot be opened from it. The script asks
  how the wallet stands (`GET /interaction/v1-rc.0/{id}/wallet-status`, the only place it asks) at
  the interval the step names and answers the step when it is ready; without it, "Check whether
  your wallet has responded" does the same.
- **The result**: signed in, linked, or why not, in one sentence that never says more than the
  auth server does. A sign-in the wallet completed in another tab goes on by itself, in the tab
  that holds the client's request. The wallet brings the browser back to the auth server, not to
  this app: the return leg needs the `__Host-qauth_wallet_flow` cookie, which no `/ui/` page gets.

### Upstream identity providers ([#639], [#670])

The `upstream` and `upstream_link` steps (`src/screens/upstream/`). Every form is a plain one, and a
provider's name, which the operator sets, is shown as text.

- **"Sign in with …"**: one button for each provider the read lists, under the address form of the
  first sign-in page and of the passkey-first page (the `upstream` slot).
- **A sign-in the provider did not complete** (`upstream` as the current step): what happened, naming
  the provider when the read does, with the trace id of the provider's callback, then what the first
  page offers: the address, the providers, "Try another way" and the paths the read lists. A realm
  that allows neither a password nor a passkey ([#1504]) starts a sign-in at this step, with no
  error and no address form.
- **An identity no account holds** (`upstream_link`): "Is this your first time here?", with "I
  already have an account" and, while the read's `create` says so, "Create a new account". The first
  leads to a sign-in whose every page says which provider it links (the read's `upstreamLink`). The
  sign-in script fills in the account at the provider, shortened, from the step's personal data. A
  link that was refused shows why, and its one button ends the sign-in.

### Profile details ([#1506])

The `profile` step (`src/screens/profile/`), whose UI graph is
`graphs/flows/core/profile-completion/ui.yaml`: the fields of the realm's user profile schema that
the person edits, asked for last. "Your details" says why it asks, from the read's `purpose`: the
account was just created, at sign-up or through an upstream provider; an admin asked; or a detail
every account needs is missing. Each field is a plain control for its type (a line of text, a date,
a native list), with the realm's label and help text shown as text, "(optional)" where it may stay
empty and the length rule in words.

- **Known values** are personal data, so the app's server never holds them: the profile script,
  `src/enhance/profile.js`, fills them in from the personal read, and hands the sign-in script the
  answer to send as JSON (`form.qauthAnswer()`). A field the person clears is emptied.
- **Without JavaScript** the form comes empty and says so, and posts each value as `values.<name>`;
  the auth server takes a blank one as left out, so it keeps what the account has. The browser
  holds a required field to a value only on a new account, which can have none yet.
- **A refused answer** (`profile_rejected`) stored nothing: each refused field is marked with why
  beside it, and the message at the top names a field the page no longer shows. What the person
  typed comes back from the personal read.
- **"Cancel sign-in"** ends the interaction. The account stays, and its next sign-in asks again
  while a required field has no value.

### Approval and admin enrolment ([#622])

The `approval` and `admin_enrolment` steps (`src/screens/approval/`, `src/screens/admin-enrolment/`),
whose UI graphs are `graphs/flows/core/approval/ui.yaml` and
`graphs/flows/core/admin-enrolment/ui.yaml`.

- **Approval**: "Review this request". What it approves is personal data, so the server render
  holds none of it; `src/enhance/approval.js` draws it from the personal read, every string as
  text: the operation's headline, each line with the value it replaces under it, the operation's
  name, whether the reader filed the request ("You asked for this change") or someone else did
  ("Another admin, or a service account, asked for this change"; the read names no requester),
  the requester's note as a quotation apart from the operation, and how many approvals it needs.
  The expiry line comes from the read's `expiresAt`, which the script counts down; once it passes
  the page says the request expired. "Approve with a passkey" (the passkey control, posting
  `decision=approve` with the assertion) is drawn disabled and stays so until the operation is on
  the page and while the request has not expired. "Decline" (`decision=deny`) and "Decide later"
  (the interaction's cancel, which decides nothing) are plain forms that work without JavaScript.
- **Approval of a change to the person's own account** ([#1665]), such as letting their AI agent do
  more: the same step and script, with `operationOf: 'account'` in the params, which the server
  render chooses its words by: "Approve this change?". Nobody else asks or approves, so the page
  leaves out the lines about other admins and the count of approvals. A note above the button
  recommends a separate device, and says why (ADR-015 Decision 10): a passkey on the computer an
  agent works on may open with a PIN or password the agent could type. Its ends are the
  `operation_of=account` pages below.
- **Admin enrolment**: `/ui/admin-enrolment` (above) starts it; the step's page explains that the
  account has no password and signs in with this passkey, says first that it cannot approve
  another admin's request for 7 days, and registers the passkey with the step's creation options
  and no name. "Cancel" ends the interaction and leaves the link usable until it expires.

### Error and info pages ([#708], [#1374])

Every error and info page is `CeremonyError` (`src/components/ceremony-error.tsx`): `libs/ui`'s
`ErrorPage` in the page shell, a heading, one sentence, one next action and the trace id, with a
copy button that `src/enhance/copy.js` shows where the Clipboard API is; without it the trace id
is still selected whole by one click. A page shows the trace id the Interaction API's problem
carried, the id the auth server logged the read under, or else its own request's, which the app
logs. `/ui/error` reads its page from the query alone, as text:

| Query                                                                    | Page                                                               |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| `code=interaction_expired`                                               | This sign-in has ended: go back to the app and start again         |
| `code=authorization_refused&reason=client`                               | This app cannot sign you in here                                   |
| `code=authorization_refused&reason=request`                              | This sign-in request is not valid                                  |
| `code=too_many_requests`                                                 | Too many attempts: wait, then start again from the app             |
| `code=logout_refused`                                                    | This sign-out request is not valid; nothing was signed out         |
| `code=logout_finished&signed_out=true`                                   | You are signed out; with `host`, the app's host as text            |
| `…&signed_out=true&accounts=all`                                         | You are signed out of all accounts                                 |
| `…&signed_out=false&accounts=one`                                        | You are signed out of this account; the others are not             |
| `code=logout_finished&signed_out=false`                                  | You are still signed in                                            |
| `code=approval_finished&result=approved`                                 | Your approval is recorded                                          |
| `code=approval_finished&result=denied`                                   | The request is declined                                            |
| `code=approval_finished&result=cancelled`                                | Nothing was decided; the request stays open                        |
| `code=approval_refused`                                                  | This approval link cannot be used                                  |
| `code=approval_refused&signed_in=false`                                  | Sign in to approve                                                 |
| `code=approval_finished&result=approved&operation_of=account`            | Your approval is recorded; the change goes on where it was started |
| `code=approval_finished&result=denied&operation_of=account`              | You declined the change; it will not be made                       |
| `code=approval_finished&result=cancelled&operation_of=account`           | Nothing was decided; the change waits                              |
| `code=approval_refused&operation_of=account`                             | This approval link cannot be used: start the change again          |
| `code=approval_refused&signed_in=false&operation_of=account`             | Sign in to approve, with the account that asked                    |
| `code=approval_refused&operation_of=account&reason=passkey_required`     | You have no passkey that can approve yet                           |
| `code=approval_refused&operation_of=account&reason=account_not_verified` | Your account is not verified yet                                   |
| `code=device_finished&result=approved`                                   | Return to your device                                              |
| `code=device_finished&result=denied`                                     | The device's request is denied                                     |
| `code=device_finished&result=cancelled`                                  | Nothing was decided; the code works until it expires               |
| `code=device_finished&result=expired`                                    | The device's code expired or was used already                      |
| `code=device_finished&result=refused`                                    | The app on the device may no longer sign in                        |
| `code=account_finished&result=signed_in`                                 | You are signed in; no app started the sign-in                      |
| `code=account_finished&result=closed`                                    | You are done here                                                  |
| `code=account_finished&result=cancelled`                                 | Nothing was changed                                                |
| `code=account_finished&result=refused`                                   | This link can no longer be used                                    |
| `code=admin_enrolment_finished&enrolled=true`                            | Your passkey is registered; approvals after 7 days                 |
| `code=admin_enrolment_finished&enrolled=false`                           | The enrolment was cancelled                                        |
| `code=admin_enrolment_refused`                                           | This enrolment link cannot be used                                 |
| any other code, or facts it does not know                                | There is nothing to continue here                                  |

## Imports

The app imports the **static entry** of `libs/ui` only (`@qauth-labs/ui`), never
`@qauth-labs/ui/interactive`, whose React Aria components need hydration. The Nx tag
`type:ceremony` keeps the app to the `scope:ui` and `scope:shared` libraries and off the React Aria
packages; the Oxlint rule `qauth/ui-static-entry` refuses the interactive entry's module paths,
which a tag rule cannot tell from the static one.

`src/contract.ts` writes out the few contract names the server needs, so its bundle does not carry
`@qauth-labs/shared-interaction-contract`; `src/contract.test.ts` holds them equal.

[#619]: https://github.com/qauth-labs/qauth/issues/619
[#620]: https://github.com/qauth-labs/qauth/issues/620
[#622]: https://github.com/qauth-labs/qauth/issues/622
[#630]: https://github.com/qauth-labs/qauth/issues/630
[#635]: https://github.com/qauth-labs/qauth/issues/635
[#638]: https://github.com/qauth-labs/qauth/issues/638
[#639]: https://github.com/qauth-labs/qauth/issues/639
[#640]: https://github.com/qauth-labs/qauth/issues/640
[#642]: https://github.com/qauth-labs/qauth/issues/642
[#643]: https://github.com/qauth-labs/qauth/issues/643
[#644]: https://github.com/qauth-labs/qauth/issues/644
[#645]: https://github.com/qauth-labs/qauth/issues/645
[#650]: https://github.com/qauth-labs/qauth/issues/650
[#652]: https://github.com/qauth-labs/qauth/issues/652
[#654]: https://github.com/qauth-labs/qauth/issues/654
[#655]: https://github.com/qauth-labs/qauth/issues/655
[#658]: https://github.com/qauth-labs/qauth/issues/658
[#661]: https://github.com/qauth-labs/qauth/issues/661
[#670]: https://github.com/qauth-labs/qauth/issues/670
[#708]: https://github.com/qauth-labs/qauth/issues/708
[#709]: https://github.com/qauth-labs/qauth/issues/709
[#844]: https://github.com/qauth-labs/qauth/issues/844
[#917]: https://github.com/qauth-labs/qauth/issues/917
[#1021]: https://github.com/qauth-labs/qauth/issues/1021
[#1369]: https://github.com/qauth-labs/qauth/issues/1369
[#1374]: https://github.com/qauth-labs/qauth/issues/1374
[#1504]: https://github.com/qauth-labs/qauth/issues/1504
[#1506]: https://github.com/qauth-labs/qauth/issues/1506
[#1665]: https://github.com/qauth-labs/qauth/issues/1665
[#1714]: https://github.com/qauth-labs/qauth/issues/1714
[#1870]: https://github.com/qauth-labs/qauth/issues/1870
