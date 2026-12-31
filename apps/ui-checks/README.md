# ui-checks

The browser checks of QAuth's user interfaces (#557, #572; ADR-020 §5 criteria 5, 6, 7 and 8;
ADR-021 §3). Each UI project registers its pages in [`pages.json`](./pages.json), and five suites
run on every page and state there, in Chromium, one more on the component gallery and three more
on the ceremony pages:

| Suite      | What fails it                                                                                                                                                                                                                                                                                                                                                                      |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `a11y`     | Any violation of axe-core's `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa` rules, once in light and once in dark (`prefers-color-scheme`); on the ceremony sign-in page also with its throttled and unavailable alerts shown (#619).                                                                                                                                    |
| `keyboard` | An interactive element Tab never reaches; an element whose focus changes nothing on the screen; Tab staying on one element (a trap; the parts of a native date or time field each take one); focus never leaving the page.                                                                                                                                                         |
| `phone`    | At 360 and 320 CSS px: a page wider than the screen (WCAG 1.4.10); a target under 24 by 24 px that no exception covers (axe `target-size`, WCAG 2.5.8); text cut off at twice the browser's text size.                                                                                                                                                                             |
| `mirror`   | At 1280 px, laid out right to left (`dir="rtl"`): a block, a cell or a line of text that is not where its mirror image is, because a style names the left or the right (#1559).                                                                                                                                                                                                    |
| `visual`   | On libs/ui's component gallery only: a full-page screenshot, light and dark, at 360 and 1280 px, that differs from its baseline in `snapshots/ui/`.                                                                                                                                                                                                                                |
| `links`    | A same-origin link on a registered page that leads to a page `pages.json` does not list, so no screen escapes the checks.                                                                                                                                                                                                                                                          |
| `no-js`    | Ceremony pages, JavaScript off: a page or a flow step that does not work; every form that lacks an `action`, posts without `method="post"` or lacks the step's CSRF input (below); and text no page may show: a stack frame, an error's raw message, SQL, a database error, a client secret, a private key or a token (#708).                                                      |
| `size`     | Ceremony pages, JavaScript on and a cold cache: more bytes, script bytes or requests than `size-budget.json` allows; a request to another origin; inline script.                                                                                                                                                                                                                   |
| `csp`      | Ceremony pages, JavaScript on, under the reference proxy's policy: a violation the browser reports (an event or a console message) or a script error, as the page loads and as its dark mode switch is pressed (#618); and the sign-in script's answers: a throttled answer's wait, the unavailable message, each keeping the address, and a sign-in through to the client (#619). |

The project imports no workspace code and nothing imports it (`scope:ui-checks` in
`.oxlintrc.json`): it judges what a browser gets, not how the code behind it is written. The lint
that catches the same faults in the editor is Oxlint's `jsx-a11y` plugin on libs/ui and every app
(`.oxlintrc.json`).

## Running it

Every registered project has a `ui-checks` target. CI lists the projects whose target is affected
(`nx show projects --affected -t ui-checks`) and runs each one's checks in a job of its own,
`ui-checks (<project>)`, side by side. A project whose checks take long is split into parts by
suite (`scripts/ci-parts.mts`), each a job: `ui-checks (admin-console 1/3)`. A new suite goes into
a part of every split project, which `src/ci-parts.test.ts` requires. The `ui-checks` check passes
when all of the jobs did. So a
change to a project, to anything it depends on, or to this directory runs its checks. Each job
uploads `dist/ui-checks/` as the artifact `ui-checks-<project>`, or
`ui-checks-<project>-<part>`: the HTML report, and for each
failed comparison the expected, actual and diff images.

```bash
pnpm --dir apps/ui-checks exec playwright install chromium-headless-shell   # once: the browser it pins
pnpm nx run ui:ui-checks                                # the gallery's pages, every suite
pnpm nx run ui:ui-checks -- --project=a11y --project=phone
pnpm nx run ui-checks:ui-checks                         # the checks' own tests
```

`nx run ui-checks:ui-checks` checks the checks: each one must fail on a page in
[`fixtures/`](./fixtures) that has its defect (a field with no label and text at 2:1, a 400 px
element, 16 px buttons, a badge that cuts its text, a keyboard trap, a hidden focus ring, a
`role="button"` Tab cannot reach) and pass a page without it. The ceremony checks run on a
fixture realm origin (`e2e/ceremony-fixture.ts`): a password step that posts to a stub
Interaction API, whose flow (`fixtures/flows/password.json`) passes with JavaScript off and fails
once the form loses its `action`, its CSRF input or its method, posts anywhere but the
Interaction API, or its answer fails; and pages in [`fixtures/ceremony/`](./fixtures/ceremony) that request another
origin, send the browser to one, run inline script, are drawn or shown by a script, need
JavaScript and hide a form that posts elsewhere in a `<noscript>`, or show a stack, SQL, a secret
or an error's raw message.

The `visual` suite compares libs/ui's component gallery only: ADR-020 §5 criterion 8 asks for visual
regression tests of the components. The apps' pages have no baselines, since one change to a shared
part redrew hundreds of full-page images and grew the repository by about 50 MB a day. The state
gallery ([below](#the-state-gallery)) captures those pages and keeps no picture of them. The suite
passes only in CI's container, where the baselines were made: another machine's
fonts and graphics stack move pixels. Run the other suites locally, and read a visual failure in
the CI artifact.

## Registering pages

An app adds itself to `pages.json`:

```jsonc
{
  "project": "developer-portal", // the Nx project; its `ui-checks` target sets UI_CHECKS_APP to it
  "description": "…",
  "server": {
    "command": "…", // builds and serves the app; Playwright starts it and waits for `url`
    "cwd": "apps/developer-portal", // from the repository root
    "url": "http://127.0.0.1:4420", // loopback only, a port no other app uses
  },
  "alsoServes": ["ceremony-app"], // optional: apps an end-to-end test goes on to; their servers start too
  "staticFocusRing": "[data-gallery-state='focus']", // optional: inside it, a ring is drawn without focus
  "pages": [
    { "id": "home", "path": "/" },
    {
      "id": "client",
      "path": "/clients/demo",
      "states": [
        { "name": "deleted", "path": "/clients/demo?deleted" },
        { "name": "german", "path": "/clients/demo", "locale": "de" }, // asked for as Accept-Language
      ],
    },
  ],
}
```

Then it adds a `ui-checks` target like `libs/ui/project.json`'s, with its own name in
`UI_CHECKS_APP`. A new page or state of the gallery (`ui`) also needs its baselines
(`nx run ui-checks:update-snapshots`). A state is a URL
that opens the page in that state, so every check reaches it without a script. A state with a
`locale` is the page asked for in that language: every check opens it in a browser set to that
locale, which sends it as `Accept-Language`, and an app that has the locale installed shows the
page in it. A state with a `status` is an error page the app serves as one, such as its `404`:
the checks expect that status of it, and 2xx of every other page. (A header set on
the page alone loses to the browser's own locale.) The ceremony
app's pages are registered in its test locale `en-XA` too (accented and 30% longer, #574), so
the phone, keyboard, accessibility and link checks show that their text comes from the catalog
and still fits 320 and 360 px.

## Ceremony pages

ADR-020 §5 criterion 5: the password, TOTP and email-code steps work without JavaScript, each form
carries the step's CSRF value (ADR-019 Decision 6), and each ceremony page has a size budget.
Passkeys, the wallet's QR code and a required bot challenge (ADR-019 Decision 5) are the only
steps that may need JavaScript. A ceremony screen registers three things, in the pull request
that builds it.

**Its page**, in `pages.json`, in an app marked `"ceremony": true` (the ceremony app is). A page
that needs JavaScript says so, and why; nothing but a passkey, a wallet or a bot-challenge page
may (`requiresJsFor`: `passkey`, `wallet` or `bot-challenge`):

```jsonc
{
  "id": "passkey",
  "path": "/ui/interaction/…",
  "requiresJs": true,
  "requiresJsFor": "passkey",
}
```

The `no-js` suite opens every other ceremony page and state with JavaScript off, in a context of
its own (the `noJs` fixture of [`src/no-js.ts`](./src/no-js.ts)), and fails it when:

- it answers anything but 2xx, or the `status` its state names (a page a form's answer leads to
  included), lands on another
  origin (a redirect, a refresh), or shows no visible `<h1>` (a page a script draws, or one it
  hides until a script shows it, shows nothing);
- a form has no `action`, or posts anywhere but an operation of the Interaction API that takes a
  form post, on the page's origin: `/interaction/v1-rc.0/{interactionId}/answer`, `…/cancel` or
  `…/locale` (the language picker's, #1365) today, with an interaction id and no query. It has no `method` or one other than `post` (a
  CSRF value never goes in a URL), or an `enctype` other than `application/x-www-form-urlencoded`;
  a submit button's `formaction`, `formmethod` and `formenctype` are held to the same;
- a form does not carry exactly one hidden, enabled input named as the Interaction API's CSRF
  member, with a value of its shape;
- it requests anything from another origin, or holds inline script: a `<script>` with code (or a
  `data:`, `blob:` or `javascript:` source), an event-handler attribute, a `javascript:` URL. A
  `data:` URL is no request: a `data:` image or font is allowed by the proxy's policy and counted
  in the file that holds it.

The operations, the CSRF member's name and the shape of its value come from the API's published
contract, `apps/docs-site/public/interaction/v1-rc.0/openapi.json`: every `POST` that takes
`application/x-www-form-urlencoded`, each path parameter matched by its schema's pattern, and the
member of the step read whose schema is `Csrf` (`csrf` today).

A page with `requiresJs` is skipped there. The `size` suite measures it like any other, and holds
its forms to the same rules, in the HTML the server sent (a form in a `<noscript>` included) and
once its scripts ran.

**Its flow**, in [`flows/`](./flows), one file per flow, when the screen does more than show
itself: `flows/<name>.json`, run with JavaScript off. A flow names its page and starts there; each
`goto` opens a path `pages.json` registers in that app. After each `goto` and `submit`, the page it
lands on is checked as above, and the flow stops at the first page that fails. Only a `submit` may
lead off the origin.

```json
{
  "page": "ceremony-app/start",
  "description": "What the flow walks through, and why.",
  "steps": [
    { "goto": "/ui/interaction/…" },
    {
      "fill": { "label": "Password", "value": "correct horse battery staple" }
    },
    { "submit": "Sign in" },
    {
      "expect": {
        "url": "/ui/interaction/…",
        "heading": "Enter your code",
        "text": "…"
      }
    }
  ]
}
```

`fill` types into the field with that label, `submit` presses the form's submit button with that
name and waits for the page the post leads to, and `expect` checks the path (and query, when it
has one), a heading and a text; at least one. A page on another origin, such as the client the
last answer redirects to, is not checked. What a flow posts is answered by the stub Interaction
API of the app's check server: the ceremony app's (`apps/ceremony-app/checks/interaction-stub.mts`)
answers the sign-in screens' posts (#619), the consent's (#630), the sign-up screens' (#644),
the recovery-code screens' (#650), the password reset's and forced update's (#645), the
passkey screens' (#652), the TOTP screens' (#654), the wallet screens' (#620), the account chooser's (#658), the device
code's (#661) and the language picker's (#1365), and a screen
that adds a form adds the answer its flow posts. A passkey
needs JavaScript, so its ceremonies are checked in the `csp` suite instead: the stub's passkeys
are for the RP ID `localhost` (an IP address is never one), those tests open the app's front as
`http://localhost:4430`, and Chromium's virtual authenticator stands in for the device. A flow that ends at the client expects its heading only: `url` names a path on the app's
origin.

**Its budget**, in [`size-budget.json`](./size-budget.json), by page: it holds for the page and
for each of its states, save a state that has a budget of its own, `<app>/<page>/<state>`.

```json
{
  "pages": {
    "ceremony-app/start": {
      "transferBytes": 128000,
      "scriptBytes": 1024,
      "requests": 6
    }
  }
}
```

The `size` suite loads the page with JavaScript on and an empty cache, counts every request until
the network is idle, the page's own included, and adds up the bodies as a compressing proxy sends
them: gzip at level 9 for text, script, JSON and SVG, fonts and images as they are, headers left
out. `scriptBytes` counts the responses the browser loads as script. A page over any number fails
with a line that names the page, what it measured and the budget; the test's `size` attachment
lists each response. It fails a request to another origin, a page that sends the browser to one,
a form the rules above refuse and inline script too, in the HTML the server sent or added by the
page's scripts, with the page's Content-Security-Policy bypassed so that what the proxy would
refuse is still requested, and seen.

A new page starts at what it measures plus 20%, as ADR-020 §6 started the spike's password page
(44.3 KB in 5 requests, budgeted at 52 KiB, 1 KiB of script and 6 requests). The ceremony app's
pages load the design system's three fonts (98 KB of them) and measure 106 KB in 5 requests,
budgeted at 128,000 bytes and 6 requests. The error page in the test locale `en-XA` loads the
Latin Extended subsets of two of them too, 136 KB in 7 requests, as a page in Turkish or German
would; that state has a budget of its own, 163,840 bytes and 9 requests, so the English page's
stays tight. Raising a budget is a pull request that edits the file, and says why. The reference proxy does not compress its answers yet; the budget is what
a page costs once it does.

## Replaying the UI graphs

A UI graph (`graphs/README.md`) says what each state of a flow shows. A replay holds the app to it: it
walks the flow in a browser, finds each node by the role and the accessible name the graph gives it,
and checks what the graph says is shown, disabled and focused. The flow's `binding.yaml` ties the two
together and extends [`graphs/bindings/apps.binding.yaml`](../../graphs/bindings/apps.binding.yaml), or
[`effects.binding.yaml`](../../graphs/bindings/effects.binding.yaml) beside it where the effect stub
(below) answers the page. The replay starts the check server (`pages.json`) of every app a flow's own
binding names, such as `{ceremonyApp}`, and refuses to start where something else holds its port.

### The effect stub

A page shows "Removing access" for as long as the request runs, and "Access was not removed" only when
it fails. [`effect-stub/`](./effect-stub) is a small API server that makes both happen on demand. It
answers each action of a domain graph that has a `route`:

| Mode   | What the action answers                                                                      | Command                                    |
| ------ | -------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `ok`   | The example of the entity it returns (the default)                                           | `control.ts ok Consent.revoke`             |
| `fail` | A problem document: a refusal of the action with its status, or a 500 where no code is given | `control.ts fail Consent.revoke not_found` |
| `hold` | Nothing, until `control.ts release` answers it, or `release --fail <code>` fails it          | `control.ts hold Consent.revoke`           |

A binding can run these commands, in a scenario's `setup` for one. `release` waits up to ten seconds for a
request that is still on its way, and the action stays on hold for the next one. A request the browser itself
makes needs no `hold`: the state's `call` names it, and delurio holds it while it checks the screen, then asks
for the answer before it goes on, so an action on hold as well is never answered.

It is a server and not a route in the browser, since the consoles call their API from their own
server. Started alone, it runs until it is stopped:

```bash
node apps/ui-checks/effect-stub/serve.ts --domain graphs/domain --upstream http://127.0.0.1:4462
```

`--upstream` gets every request that is no action of the domain, such as the reads of a page whose
actions are not drawn yet. The stub listens on 127.0.0.1:4470 (`--port`) and asks nobody who they
are: it is for tests on one machine.

An app is pointed at it by the variable that says where its API is:

| App                | Variable                      | What else is behind it                                                                                                      |
| ------------------ | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `ceremony-app`     | `INTERACTION_API_URL`         | Nothing. A form posts to the page's own origin, so the front sends `/interaction/` to the stub too                          |
| `account-console`  | `ACCOUNT_CONSOLE_ISSUER`      | The realm's sign-in: the realm behind `--upstream` must name the stub's address as its issuer                               |
| `admin-console`    | `ADMIN_CONSOLE_ADMIN_API_URL` | Nothing. The console signs each call for the address it calls, so an API behind `--upstream` must expect the stub's address |
| `developer-portal` | `AUTH_SERVER_URL`             | Nothing                                                                                                                     |

Each app's check server (`apps/<app>/checks/serve.mts`) sets that variable to its own fake API today.
The pull request that binds an app's first flow puts the stub between the two.

### The fixture page

[`fixtures/replay/`](./fixtures/replay) proves the binding and the stub: `page.html`, plain HTML and a
few lines of script, implements ADR-021's worked example, removing an app's access
(`graphs/revoke-consent`), and `server.ts` serves it as a console would, calling the API itself. The
same file makes three broken copies, each with one edit: a dialog labelled by nothing, a focus that
does not come back after Cancel, and a button with the wrong name.

### Running a replay

```bash
pnpm exec delurio login                                        # once
DELURIO_PROJECT=<id> pnpm nx run ui-checks:replay              # every UI graph with a binding
DELURIO_PROJECT=<id> pnpm nx run ui-checks:replay -- --here              # the same, walked on this machine
DELURIO_PROJECT=<id> pnpm nx run ui-checks:replay -- --copy wrong-name   # a broken copy: it must fail
```

This is delurio's own engine. It runs at [delur.io](https://delur.io) and walks the pages through a
connection this machine opens, so it needs a project there and a sign-in. By delurio's README, this is
sent: the graphs and the bindings of the replayed flows, a picture of each step that fails, and a value
of a binding's `data` or `{env.NAME}` when a step uses it. So a binding is for an app with made-up data,
never for one with real people's. The engine reaches the addresses of the binding's `apps`, which it
prints first, and nothing else on the machine. `dist/ui-checks/replay/` gets each flow's `replay.md`,
`replay.json` and `coverage.json`, and `coverage.txt`, which names each state and transition no walk
reached.

With `--here` the engine walks the pages on this machine, in a Chromium that is already on it: the one
`CHROME` names, one on the `PATH`, or Playwright's. delurio fetches the engine once and checks its
signature at every start. It still needs the project and the sign-in, and sends the report alone: what
each step expected and showed, with the secrets masked, and no picture. The runs wait for no place at
delur.io. delurio gives its engine to QAuth's workspace and a few others so far, for Linux on x86-64;
elsewhere, leave `--here` out.

CI's `ui-checks-replay` job runs it with `--here` whenever this project is affected, as by any change to
a graph, and its `graphs-coverage` job then names each state and transition no replay reached (`graphs/README.md`,
"What CI runs"). delurio takes no pull request from a fork
([ADR-021](../../docs/adr/021-flows-and-ui-as-semantic-graphs.md) Decision 3). So on every pull request
[`e2e/self-test-replay.e2e.ts`](./e2e/self-test-replay.e2e.ts), one of the checks' own tests, walks the
fixture page and its copies in the pinned Chromium: delurio's published module says which walks to take
and what each state shows, and the test presses, runs the binding's commands and compares. It reads
only what this fixture uses, so it is no replay of another flow.

## The state gallery

A picture of each state of the flows, for a reviewer to look at: the states of a flow as the running
app shows them, not the components of `libs/ui` (that is the component gallery, `libs/ui/gallery`).

```bash
DELURIO_PROJECT=<id> pnpm nx run ui-checks:gallery                              # every UI graph with a binding
DELURIO_PROJECT=<id> pnpm nx run ui-checks:gallery -- fixture.revoke-consent    # the fixture page alone
DELURIO_PROJECT=<id> pnpm nx run ui-checks:gallery -- fixture.revoke-consent --copy other-danger
```

delurio's engine takes it (`delurio replay --gallery`), so it needs what a
[replay](#running-a-replay) needs, and the same is sent. More of the page is seen, too: delur.io's own
browser opens every state, captures it there and hands the pictures over, and gets each baseline its
capture differs from. By delurio's README it keeps neither. So this too is for made-up data only. Each state with a screen is reached
through the flow's binding and captured in light and dark, 360 and 1280 px wide (`gallery` in
[`apps.binding.yaml`](../../graphs/bindings/apps.binding.yaml)), and scanned with the WCAG 2.2 AA rules.
`dist/ui-checks/gallery/` gets:

- `<graph id>/index.html`, delurio's page of the flow's captures, with its reports and the pictures in
  `captures/<state>/<theme>-<width>.png`; beside one that changed, its baseline (`.expected.png`) and the
  difference (`.diff.png`);
- `a11y.json`, the accessibility findings by graph id and state;
- `summary.md`, the job's summary in CI: how many states, how many changed, how many findings.

The run fails on a state that is not reached, on one the report leaves out, and on a capture that is not its
baseline to the last pixel, and names the graph and the state. A finding is reported and fails nothing: the `a11y` suite is what fails a page.

**In CI**, the job `ui-checks-replay` takes the gallery before the replay, whenever this project is affected, as by any
change to a graph. It uploads the folder as the artifact `graphs-gallery`, and `summary.md` is on the run's page. A
pull request from a fork gets no gallery, and the summary says so. The step in `ci.yml` names the flows it takes, so
far the fixture page's alone. A flow whose gallery passes whole is added there, and one that gets baselines must be: a
test of this project fails until it is.

Since 2026-12-31 a failed gallery does not fail that job, while delur.io's end of the connection is down: the run's page
says that it failed. This is temporary, and the step in `ci.yml` says what ends it.

**A run of every flow does not pass today.** The fixture page's gallery is whole, and passes. Of the others:

- **delurio's service refuses some flows.** At 0.31.0 it takes no gallery of a flow with a state named
  `<error>.<cause>`, such as `sign_in_started.account_ended`, says that the report "is not one the panel keeps",
  and stops there. Name the flows that have none until delurio mends it.
- **Some states are led to by no scenario.** A state is reached only from a scenario its binding has, and many of
  the apps' bindings have none that leads to, say, a refused password: a replay walks the main story and the way
  to each end it can, and needs no more. The exits of a flow count too. A scenario that leads to the state mends it.
- **Some pages have a check server that answers otherwise than the graph.** The ceremony app's signs in as soon as
  the password is right, so `offeringPasskey` of `core.passkey`, the passkey asked for after it, shows another page.

The run names each of those states and fails. The ones it reaches are captured and scanned all the same.

A state is captured once, on the shortest way to it: one that can show an error too has no picture of the error.
A state that waits for the server is captured only where its binding names the request, which delurio holds
while it looks. Without that the report leaves the state out:

```yaml
states:
  pending:
    call: { url: '**/revoke', method: POST }
```

**Which flows have baselines.** Those whose own binding names the folder, as the fixture page's does:

```yaml
gallery:
  baseline: ../../../../baselines/graph-states/fixture.revoke-consent # from the binding's folder
```

A baseline is `baselines/graph-states/<graph id>/<state>/<theme>-<width>.png`. The flows of the apps name
none, for the reason their pages have no baselines in the `visual` suite: 21 flows are about 600 pictures,
drawn again with each change to a shared part. A binding that gets the key and its pictures is held to them
from then on.

The fixture page has three more copies for the gallery: one with another danger colour, one whose last state
is too faint to read, and one without that state's markup. `e2e/self-test-replay.e2e.ts` holds each to the
states it is meant for, on every pull request and with no account.

## Known exceptions

[`a11y-allowlist.json`](./a11y-allowlist.json) lists the axe findings a page may keep, each with
its reason:

```json
{
  "entries": [
    {
      "page": "ui/tokens",
      "rule": "color-contrast",
      "target": ".swatch-muted",
      "width": 320,
      "reason": "A full sentence: why the finding is not a fault here."
    }
  ]
}
```

`page` is `<app>/<page>` or `<app>/<page>/<state>`; `target` (axe's selector) narrows the entry to
one element; `width` makes it an exception of the phone check at that width, without it the entry
belongs to the `a11y` suite. An entry that no longer matches a finding fails the check, so the
list only holds what still fails.

## Updating the baselines

```bash
pnpm nx run ui-checks:update-snapshots
```

This rewrites both kinds. `-- --only components` and `-- --only graph-states` rewrite one.

**The state gallery's**, `baselines/graph-states/`, are what delurio's engine captured, so they need
`DELURIO_PROJECT` and a sign-in, and no Docker. Without the variable they stay as they are, and the run says so.
delurio writes them once every flow is walked, and takes away those of a state that is gone. Without a project, take
CI's: the artifact `graphs-gallery` has each capture as `<graph id>/captures/<state>/<theme>-<width>.png`. Look at the
ones you meant to change, and copy those files alone.

**The component gallery's**, `snapshots/ui/`, need Docker. The working tree (tracked files and new ones git does not ignore, but no key or
`.env` file) goes into a fresh container of the image CI's UI checks run in, as x86-64 like
CI's runners (emulated on another CPU, since another CPU's Chromium draws other pixels). It
installs the workspace, runs the `visual` suite with `--update-snapshots=all` and sends the new
PNGs back; then `snapshots/ui/` is replaced with them. Read
`git diff --stat apps/ui-checks` and look at every image that changed before you commit
it.

Without Docker, take CI's: when the gallery's checks fail, the job `ui-checks (ui)` runs the `visual` suite again
with `--update-snapshots=changed` and uploads the result as the artifact
`ui-checks-snapshots-ui`, in the layout of `snapshots/`. Copy in the PNGs of the components you meant to change, and only PNGs.

## Moving Playwright

The browsers come from the CI job's container image (Playwright's own, pinned by digest), not
from a download: there is nothing to cache, and the job starts with the browser `@playwright/test`
expects. A Playwright bump changes three places together: the version in
`pnpm-workspace.yaml`'s catalog (`@playwright/test`, and `playwright`, which the unit suite's
browser tests run on), the job's `container.image` in the CI workflow, and `IMAGE` in
[`scripts/update-snapshots.mjs`](./scripts/update-snapshots.mjs) (a test compares the last with
the catalog, and the catalog's two pins with each other). Then regenerate the baselines, since a new Chromium draws text a little differently.
