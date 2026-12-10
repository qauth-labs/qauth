# ui-checks

The browser checks of QAuth's user interfaces (#557, ADR-020 §5 criteria 6, 7 and 8; ADR-021
§3). Each UI project registers its pages in [`pages.json`](./pages.json), and five suites run on
every page and state there, in Chromium:

| Suite      | What fails it                                                                                                                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `a11y`     | Any violation of axe-core's `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa` rules, once in light and once in dark (`prefers-color-scheme`).                                                  |
| `keyboard` | An interactive element Tab never reaches; an element whose focus changes nothing on the screen; Tab staying on one element (a trap); focus never leaving the page.                                     |
| `phone`    | At 360 and 320 CSS px: a page wider than the screen (WCAG 1.4.10); a target under 24 by 24 px that no exception covers (axe `target-size`, WCAG 2.5.8); text cut off at twice the browser's text size. |
| `visual`   | A full-page screenshot, light and dark, at 360 and 1280 px, that differs from its baseline in `snapshots/`.                                                                                            |
| `links`    | A same-origin link on a registered page that leads to a page `pages.json` does not list, so no screen escapes the checks.                                                                              |

The project imports no workspace code and nothing imports it (`scope:ui-checks` in
`.oxlintrc.json`): it judges what a browser gets, not how the code behind it is written. The lint
that catches the same faults in the editor is Oxlint's `jsx-a11y` plugin on libs/ui and every app
(`.oxlintrc.json`).

## Running it

Every registered project has a `ui-checks` target; CI's `ui-checks` job runs
`nx affected -t ui-checks`, so a change to a project, to anything it depends on, or to this
directory runs its checks. The job uploads `dist/ui-checks/` as the artifact `ui-checks`: the HTML
report, and for each failed comparison the expected, actual and diff images.

```bash
pnpm --dir apps/ui-checks exec playwright install chromium-headless-shell   # once: the browser it pins
pnpm nx run ui:ui-checks                                # the gallery's pages, every suite
pnpm nx run ui:ui-checks -- --project=a11y --project=phone
pnpm nx run ui-checks:ui-checks                         # the checks' own tests
```

`nx run ui-checks:ui-checks` checks the checks: each one must fail on a page in
[`fixtures/`](./fixtures) that has its defect (a field with no label and text at 2:1, a 400 px
element, 16 px buttons, a badge that cuts its text, a keyboard trap, a hidden focus ring, a
`role="button"` Tab cannot reach) and pass a page without it.

The `visual` suite passes only in CI's container, where the baselines were made: another machine's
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
`UI_CHECKS_APP`, and runs `nx run ui-checks:update-snapshots` for its baselines. A state is a URL
that opens the page in that state, so every check reaches it without a script. A state with a
`locale` is the page asked for in that language: the checks send it as `Accept-Language`, and an
app that has the locale installed shows the page in it. The ceremony app's error page is
registered in its test locale `en-XA` (accented and 30% longer, #574), so the phone check shows
that its text comes from the catalog and still fits 360 px. Such a state has no visual baseline:
its text is machine-made. delurio's state
gallery (UIP-06, #572) reads the same file.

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
pnpm nx run ui-checks:update-snapshots                 # every app in pages.json
pnpm nx run ui-checks:update-snapshots -- --app ui     # one app
```

It needs Docker. The working tree (tracked files and new ones git does not ignore, but no key or
`.env` file) goes into a fresh container of the image CI's `ui-checks` job runs in, as x86-64 like
CI's runners (emulated on another CPU, since another CPU's Chromium draws other pixels). It
installs the workspace, runs the `visual` suite with `--update-snapshots=all` and sends the new
PNGs back; then that app's directory under `snapshots/` is replaced with them. Read
`git diff --stat apps/ui-checks/snapshots` and look at every image that changed before you commit
it.

Without Docker, take CI's: when the checks fail, the `ui-checks` job runs the `visual` suite again
with `--update-snapshots=changed` and uploads the result as the artifact `ui-checks-snapshots`, in
the layout of `snapshots/`. Copy in the PNGs of the pages you meant to change, and only PNGs.

## Moving Playwright

The browsers come from the CI job's container image (Playwright's own, pinned by digest), not
from a download: there is nothing to cache, and the job starts with the browser `@playwright/test`
expects. A Playwright bump changes three places together: the version in
`pnpm-workspace.yaml`'s catalog, the job's `container.image` in the CI workflow, and `IMAGE` in
[`scripts/update-snapshots.mjs`](./scripts/update-snapshots.mjs) (a test compares the last with
the catalog). Then regenerate the baselines, since a new Chromium draws text a little differently.
