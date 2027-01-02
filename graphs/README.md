# graphs/

QAuth's flows and screens, written as semantic graphs
([ADR-021](../docs/adr/021-flows-and-ui-as-semantic-graphs.md)). Each graph is the specification of
a flow; the code implements it, and CI checks the one against the other. Nothing here is compiled
into code.

New here? Read [Writing a graph](#writing-a-graph): the order of work, an example to try, and how to
read a failure. The sections after it are the reference: [the commands](#the-commands),
[claims](#claims), [the domain](#the-domain-graph), [flows and their bindings](#flow-conventions),
[screens](#ui-graphs) and [navigation](#navigation-graphs).

## The format and its tools

The graphs are written in `delurio-graph/0`, the format of delurio, a separate project that owns
the format and every tool that reads it: the checker, the test-path generator, the replay on a
running QAuth, the state pages and the domain extraction. QAuth defines no schema of its own and
builds no graph tooling (ADR-021, amendment of 2026-10-22). Two small scripts stand in for checks
delurio has not published yet, `scripts/graph-kit/` and `scripts/graph-domain/`, and each goes once
delurio has its check.

This guide says what is QAuth's own. delurio documents the rest:

| For                                          | Read                                                |
| -------------------------------------------- | --------------------------------------------------- |
| Every key of a flow, a screen and the domain | [SPEC.md][spec]: [§2][flow], [§4][ui], [§5][domain] |
| What a finding is, and the exit codes        | [SPEC.md §10][findings]                             |
| The commands                                 | [README.md][readme], or `pnpm exec delurio --help`  |
| What a release changed                       | [CHANGELOG.md][changelog]                           |

QAuth pins delurio **0.32.1**, and the links are to that release. Where this file says SPEC.md, it
means delurio's.

**The format is outside QAuth's 1.0 stability promise** (ADR-021 Decision 6): it is delurio's, and it
will change. QAuth moves to a new delurio version, or a new format version, by one pull request that
bumps the pin and changes the graphs with it:

1. Read what the release changed, and set the exact version of `@delurio/cli` in the catalog of
   `pnpm-workspace.yaml`. pnpm refuses a release until it is seven days old (`minimumReleaseAge`): wait
   for it. An earlier one is for the maintainers to allow, for the reasons that file gives beside
   `minimumReleaseAgeExclude`.
2. Run `pnpm install`, `pnpm exec delurio extract` and `pnpm nx run graphs:verify`, and mend what the
   new release finds.
3. Name the new version above and in the links below. `pnpm nx test docs-checks` fails until both are
   the pinned one.

[spec]: https://github.com/delurio-labs/delurio/blob/v0.32.1/SPEC.md
[flow]: https://github.com/delurio-labs/delurio/blob/v0.32.1/SPEC.md#2-flow-kind-flow
[ui]: https://github.com/delurio-labs/delurio/blob/v0.32.1/SPEC.md#4-ui-kind-ui
[domain]: https://github.com/delurio-labs/delurio/blob/v0.32.1/SPEC.md#5-domain-kind-domain
[findings]: https://github.com/delurio-labs/delurio/blob/v0.32.1/SPEC.md#10-checks-and-findings
[readme]: https://github.com/delurio-labs/delurio/blob/v0.32.1/README.md
[changelog]: https://github.com/delurio-labs/delurio/blob/v0.32.1/CHANGELOG.md

## Layout

```text
graphs/
  domain/                the domain graph (kind: domain): entities, fields and edges generated
                         from the Drizzle tables and the Zod schemas, plus hand-written overlays
                         for sensitivity, policies and invariants
  flows/<area>/<flow>/   one delurio graph directory per flow
    flow.yaml            the statechart (kind: flow)
    ui.yaml              the screens, for a flow that has them (kind: ui)
    catalog/en.json      the UI strings that ui.yaml names
    binding.yaml         where a running QAuth is found when delurio replays the flow
  nav/<app>/nav.yaml     an app's navigation graph (kind: nav)
  bindings/              shared bindings that per-flow binding.yaml files extend, and how a replay signs
                         in: apps.binding.yaml, where the apps run, for a flow replayed in a browser,
                         effects.binding.yaml, the same on the effect stub, for one whose steps it answers,
                         and server.binding.yaml, where the server runs and its clients, for one
                         replayed over HTTP
  fixtures/              the seed data a replay starts from: seed-manifest.json (the clients) and
                         users.sql (the accounts)
    flows/<flow>/        two flows that prove the shared server binding: health and callers
  kits/libs-ui/          the delurio kit that draws the state pages with the look of libs/ui
  claims.yaml            every API operation and every page, each with the graphs that cover it or why none does
```

`graphs/` is also a small Nx project, `graphs` (`project.json`), whose targets run delurio's tool,
and beside it the few rules delurio does not check yet. It holds no code, so nothing can import it
and it has no lint boundary.

The areas under `flows/` follow the beta order of ADR-018 and the apps of ADR-020: `core`,
`authority-tree` and `federation` for protocol flows, `ceremony`, `account`, `admin` and
`developer` for the flows of each app. A flow is named after what it does, such as
`flows/core/authorize/` or `flows/account/revoke-consent/`.

Every document names the format version and its kind:

```yaml
schema: delurio-graph/0
kind: flow # or domain, ui, nav, binding, tutorial
```

## Writing a graph

### The order of work

**The graph first, then the code**, in one pull request: a flow's pull request does not merge without
its graph (ADR-021 Decision 4).

1. **Draw the flow.** A new one is a folder `flows/<area>/<flow>/` with a `flow.yaml` of
   `status: proposed` and, for screens, a `ui.yaml` and its `catalog/en.json`. A change to a flow
   starts in the files it has. The rules are under [Flow conventions](#flow-conventions) and
   [UI graphs](#ui-graphs).
2. **Give the domain what the flow needs**: an action it invokes, the policy of who may do it, a column
   that is secret. They go in an [overlay](#generated-and-hand-written-files). A new table, column or
   request schema is the one thing written in the code first, as the domain is generated from it.
3. **Check it before you write code**: `pnpm nx run graphs:check`, then read it as a
   [page](#checking-the-graphs).
4. **Write the code** and its tests. Then name in each state the line that does it (`source:`), and give
   each new API operation and page its [claim](#claims).
5. **Bind it**, so that a replay can walk it on a running QAuth: [over HTTP](#bindings) or
   [in a browser](#bindings-of-a-flow-with-screens). What no replay can bring about, such as a store
   that fails, is walked [in a test](#walking-a-flow-in-a-test).
6. **Run `pnpm nx run graphs:verify` before you commit.**

A change to the code that leaves the graph right says so in the pull request:
[`Graph: unchanged — <reason>`](#code-and-graph-change-together).

### An example: removing an app's access

ADR-021's worked example, `account.revoke-consent`, in `delurio-graph/0`. To try it, save each block
as the file named above it. The repository holds none of the four: the real page is drawn in
`flows/account/console-connected-apps/`.

`graphs/flows/account/revoke-consent/flow.yaml` says what can happen. `pending` invokes an action of
the domain, and has a way on when it succeeds (`DONE`), when it is refused (`FAIL.refused`) and when it
breaks (`FAIL.server`):

```yaml graphs/flows/account/revoke-consent/flow.yaml
schema: delurio-graph/0
kind: flow
id: account.revoke-consent
title: Remove an app's access
status: proposed
domain: qauth

context:
  tried: { values: [false, true], initial: false }

effects:
  markTried: { set: { tried: true } }
  forget: { set: { tried: false } }

failures:
  pending: { from: Consent.revoke, refused: [not_found], server: [5xx] }

main: [REVOKE, CONFIRM, DONE]

initial: idle
states:
  idle:
    title: Show the app and Remove access
    on:
      REVOKE: asking
  asking:
    title: Ask before the access is removed
    on:
      CONFIRM: pending
      CANCEL: { target: idle, effect: [forget] }
  pending:
    title: Remove the access
    invoke: { action: Consent.revoke }
    on:
      DONE: revoked
      FAIL.refused: { target: asking, effect: [markTried] }
      FAIL.server: { target: asking, effect: [markTried] }
  revoked:
    type: final
    title: Say that the access is removed
```

`graphs/domain/consent-revoke.yaml` is an overlay. The table gives `Consent` its fields; the overlay
adds the action with its refusals, and who may run it, with which scope and on which rows. No check
reads `where`, so the reviewer holds it:

```yaml graphs/domain/consent-revoke.yaml
schema: delurio-graph/0
kind: domain
id: qauth

policies:
  - actor: account
    needs: qauth:account:write
    where: 'Consent.userId = caller'
    write: [Consent]
    do: [Consent.revoke]

actions:
  Consent.revoke:
    body:
      type: object
      required: [id]
      properties:
        id: { type: string, format: uuid }
    result: { returns: Consent }
    refusals:
      not_found:
        status: 404
        note: No active consent has the id, or it is another user's. The answer is the same, so it never says which.
    sideEffects:
      - revokedAt = now, and the app's unredeemed codes and refresh tokens for the user end with it
      - the event consent.revoked is recorded in the same transaction
      - an access token the app already holds works until it expires
```

`graphs/flows/account/revoke-consent/ui.yaml` says what each state shows (`in`), and what a press
sends (`emits`):

```yaml graphs/flows/account/revoke-consent/ui.yaml
schema: delurio-graph/0
kind: ui
id: account.revoke-consent
flow: account.revoke-consent
title: Remove an app's access
status: proposed
catalog: catalog/en.json
locales: [en]
kit: ../../../kits/libs-ui
samples: { app: Example Notes }
changes: { key: Revoke.changes }

focus:
  revoked: done

nodes:
  page:
    type: page
    component: Page
    initialFocus: revoke
    in: [idle, asking, pending, revoked]
  revoke:
    type: action
    component: Button
    role: button
    intent: destructive # it opens the question, and never runs the action itself
    text: { key: Revoke.open }
    in: [idle]
    emits: REVOKE
  ask:
    type: page
    component: Page
    role: alertdialog
    name: { labelledBy: title }
    initialFocus: cancel
    in: [asking, pending]
  title:
    type: text
    component: Heading
    role: heading
    text: { key: Revoke.title, params: { app: app } }
    in: [asking, pending]
  failure:
    type: alert
    component: Alert
    role: alert
    tone: danger
    text: { key: Revoke.failure }
    in: [asking]
    when: tried
  cancel:
    type: action
    component: Button
    role: button
    intent: dismiss
    text: { key: Revoke.cancel }
    in: [asking, pending]
    disabledIn: [pending]
    emits: CANCEL
  confirm:
    type: action
    component: Button
    role: button
    intent: confirm # the answer that lets the action run
    tone: danger
    text: { key: Revoke.confirm }
    in: [asking, pending]
    disabledIn: [pending]
    emits: CONFIRM
  busy:
    type: status
    component: Status
    role: status
    text: { key: Revoke.busy }
    in: [pending]
  done:
    type: status
    component: Status
    role: status
    text: { key: Revoke.done }
    in: [revoked]

edges:
  - { labelledBy: [ask, title] }
  - { triggers: [revoke, asking] }
  - { returnsFocus: [ask, revoke], whenGone: done }
```

`graphs/flows/account/revoke-consent/catalog/en.json` has the words:

```json graphs/flows/account/revoke-consent/catalog/en.json
{
  "Revoke.changes": "The app can no longer renew its access. Access it already holds works until it runs out.",
  "Revoke.open": "Remove access",
  "Revoke.title": "Remove {app}'s access?",
  "Revoke.failure": "Access was not removed. Reload the page and try again.",
  "Revoke.cancel": "Cancel",
  "Revoke.confirm": "Remove",
  "Revoke.busy": "Removing access",
  "Revoke.done": "Access removed"
}
```

`pnpm nx run graphs:verify` passes with the four in place. It needs the browser `apps/ui-checks`
pins, once per machine: `pnpm --dir apps/ui-checks exec playwright install chromium-headless-shell`.

### Reading a failure

Let the dialog also ask why. Add a field to the `nodes` of `ui.yaml`, the first of them:

```yaml
nodes:
  reason:
    type: field
    component: TextField
    role: textbox
    in: [asking, pending]
    disabledIn: [pending]
```

and run `pnpm nx run graphs:verify` again. It fails, with this line in its output. Where Nx prints only a
summary, as it does for a coding agent, add `--output-style=static` or open the log it names:

```text
graphs/flows/account/revoke-consent/ui.yaml:17:3: error: the field reason has neither a text nor a name, so a screen reader says what kind of control it is and not what it does: give it a text, or, where it shows only an icon, a name (SPEC.md §4) [accessible-name-missing]
```

A finding gives the file, the line and the column, what is wrong and mostly what to do, and at the end
the rule in brackets. [UI rules](#ui-rules), [The rules of the domain](#the-rules-of-the-domain) and
[Structure](#structure) say why QAuth holds a rule, and delurio's SPEC.md says what it reads; for this
one, [§4][ui]. `note:` lines after a finding show the path that leads to it. The kit check draws the
same field and reports it too, as `kit-name`.

Give the field its label, `text: { key: Revoke.reason }`. The next run fails with
`catalog-key-missing`, since the catalog has no such key. Add `"Revoke.reason": "Why?"` to `en.json`,
and the graphs are clean again. Then remove the example:

```sh
rm -r graphs/flows/account/revoke-consent graphs/domain/consent-revoke.yaml
```

## The commands

| Command                           | What it checks                                                                                                                   | What it needs                                            |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `pnpm nx run graphs:verify`       | the static checks: the four below. **Run it before a commit**; CI runs it on every pull request that touches what they read      | the browser of `graphs:kit-check`                        |
| `pnpm nx run graphs:check`        | every graph, by delurio's rules and the [rules of the domain](#the-rules-of-the-domain)                                          | nothing                                                  |
| `pnpm nx run graphs:kit-check`    | [the kit](#the-kit) draws each screen as its graph says                                                                          | the browser `apps/ui-checks` pins                        |
| `pnpm nx run graphs:domain-drift` | the [generated files](#generated-and-hand-written-files) of the domain are what the code gives                                   | nothing                                                  |
| `pnpm nx run graphs:claims`       | every operation and page has [a graph or a reason](#claims), and changed code its changed graph                                  | the git history                                          |
| `pnpm nx run graphs:replay`       | a running QAuth answers as the [protocol flows](#replaying-a-protocol-flow) say                                                  | a throwaway server, a project at delur.io                |
| `pnpm nx run ui-checks:replay`    | the pages do what the [flows with screens](#bindings-of-a-flow-with-screens) say, in a browser                                   | a project at delur.io, and an app with made-up data only |
| `pnpm nx run ui-checks:gallery`   | every state of the [flows with screens](#bindings-of-a-flow-with-screens) is reached, and looks as its baseline where it has one | a project at delur.io, and an app with made-up data only |
| `pnpm nx run graphs:flow-tests`   | the real code answers as the flows say, [where no replay can walk them](#walking-a-flow-in-a-test)                               | Docker                                                   |

The exit codes are delurio's, and QAuth's scripts beside it keep to them:

- `0`: every graph is clean;
- `1`: a graph cannot be loaded, such as a YAML error, a YAML anchor or alias, an unknown state, an
  unknown name in an expression, an `always` list that does not cover every context, a nested state,
  or a graph written for a newer format. A check that could not run is `1` too;
- `2`: a finding, such as a key the schema does not know, a state no situation reaches, a step with no
  failure path, an anchor that does not resolve, a broken assertion, or a broken rule of the screens.

Nx itself exits `1` whatever failed, so read the last line of each check. delurio's `check` and `claims`
end with the code (`…; exit 2`), and the scripts beside it with their count of errors (`graph-domain: …`,
`graphs:kit-check: …`): `graphs:check` runs one of each, and both must be clean. A replay has codes of
its own: `0` when every step matched, `1` when one did not, and `2` when it could not run. The state
gallery has the same three, for its captures. The flow tests end with `0` when every test passed and `1`
when one did not.

## Checking the graphs

delurio's open command-line tool, `@delurio/cli`, checks the graphs. It is a development dependency
of the root and of `apps/ui-checks`, the browser checks, pinned to an exact version in the catalog of
`pnpm-workspace.yaml`. No app or lib that ships depends on it, and no shipped image carries it: the auth-server image deploys with `--prod`, and the
portal and migration-runner images copy only build output. The development images install every
development dependency, this one included.

```sh
pnpm nx run graphs:check
```

runs `delurio check graphs --strict` from the repository root, and beside it the rules of the domain
graph that delurio lacks ("The rules of the domain", below). In delurio's check, every directory under
`graphs/` that holds a `flow.yaml` or a `nav.yaml` is loaded and checked, and every `flow.yaml`, `ui.yaml`, `nav.yaml`, `binding.yaml` and `catalog/*.json` is
checked against its kind's JSON Schema (the `schema` rule). The
`kind: domain` files of `domain/` are read as one domain, `qauth`, merged key by key, and checked
against the domain schema; a plain value or a list, such as an entity's `examples`, is given in one
file only. It needs no server, no database and no network. It does read the code the graphs cite:
every `source:` anchor is resolved from the repository root, and a file that is not there or a line
past its end is a finding (`source-unresolved`). So Nx caches it on `graphs/**`, the code trees the
anchors name (`apps/auth-server/` and `libs/`), the rules beside it (`scripts/graph-domain/`) and the
pinned version; a test of `docs-checks` fails when an anchor names a file outside those trees, and the tree is then added to the inputs in
`project.json`. [Reading a failure](#reading-a-failure) shows a finding, and
[The commands](#the-commands) the exit codes.

To read a flow as a page, with its diagram, every way it ends and its guarantees:

```sh
pnpm exec delurio page graphs/flows/core/logout
```

writes `graphs/flows/core/logout/viz/`, which is git-ignored.

### What CI runs

```sh
pnpm nx run graphs:verify
```

runs the four checks that need no server, no network and no account: this one, the kit check ("UI
graphs", below), `graphs:domain-drift` ("The domain graph", below) and `graphs:claims` ("Claims",
below). CI's `affected (verify)` job
runs it on every pull request that changes a graph or the code the checks read, a fork's included, and
shows each finding on the line it names. On a push to `main` the findings also go to the repository's
code scanning.

The replays need a running QAuth, so they run in the jobs that start one: `wire-suite` replays every
flow bound for HTTP ("Replaying a protocol flow", below), and `ui-checks-replay` every flow bound for
the browser (`apps/ui-checks/README.md`). Both prove who they are to delurio with the short-lived
token GitHub signs for the job, so the repository stores no key. delurio replays no pull request from
a fork: there the jobs say so, and the push to `main` replays.

`ui-checks-replay` first takes the state gallery (`ui-checks:gallery`) of the flows its step names, and
fails on a state it does not reach and on a capture that is not its baseline any more. The artifact
`graphs-gallery` has the pictures, of a changed one also what was expected and the difference, and the
accessibility findings (`apps/ui-checks/README.md`, "The state gallery").

A pull request that changes neither a graph, nor the server, nor a library it is built of, nor the
replay's scripts replays no flow, and `graphs-coverage` is skipped. The `inputs` of `graphs:replay` say
which files count. A push to `main` always replays the protocol flows.

Some ends no replay reaches: a background job, a store or a signer that fails, an engine another flow
asks. QAuth's own tests walk those (`flow-tests`, "Walking a flow in a test", below).

`graphs-coverage` then joins the reports of all three and fails on every state and transition none
reached (ADR-021 §3). It has no list of exceptions. Its summary has one row per flow, and what the change
does to each graph it touches (`delurio diff`). When a change affects no browser replay, it checks the
flows without screens alone and says so. A flow with neither a binding nor a flow test has every state
unreached, so a new flow comes with one of them. The check is red too when a report is missing or
malformed, and `ci-ok` does not pass without it.

## Claims

A flow's pull request does not merge without its graph (ADR-021 Decision 4). `graphs:claims` holds two
things to that: every API operation and every page has a graph or a reason, and a change to the code
of a graph changes the graph.

```sh
pnpm nx run graphs:claims
```

### Every operation and page has an entry

`claims.yaml` names what lists them, the OpenAPI documents of the auth server and the route tree of
each UI app, and gives each operation (`METHOD /path`) and each page (its path) one entry (delurio's
SPEC.md §15). The entry has one class:

| Class                       | For                                                                                                                                                 |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `flows: [<flow id>, …]`     | what a flow graph draws. Each flow lists it back in `claims` of its `flow.yaml`                                                                     |
| `resource: <Entity>`        | a plain create, read, update or delete of one entity of the domain graph, with no steps to draw                                                     |
| `stateless: <why>`          | one request, one answer and no state, such as discovery. The wire suite covers it                                                                   |
| `system: <why>`             | what is for machines and operators, such as a health check                                                                                          |
| `pending: { issue, until }` | a flow that still has no graph: the issue that tracks it, and the day it is due, which no check reads. **It may only shrink**: CI refuses a new one |

So a new operation or page comes with its entry, and with its graph when it is a flow. A security
operation of the admin API (`x-qauth-class: security`) is always a flow: it runs behind an approval, so
a test in `scripts/graph-ci/` refuses any class for it but `flows` and `pending`.
`graphs:check` fails when one has no entry (`claim-missing`), when an entry is for something that is
gone (`claim-gone`), when the entry and the flow do not name each other (`claim-unlisted`), and when no
domain has the entity (`claim-entity-unknown`). A new UI app, or a document for a new API family, is a
new source; a test in `scripts/graph-ci/` fails until it is there.

What no source lists has no entry, so a new one is the reviewer's to see. Two kinds are not listed:

- a route of the auth server that is hidden from the OpenAPI documents (`hide: true`). The callback an
  upstream provider sends the browser to, `/upstream/{type}/callback`, is one, and
  `federation.upstream-sign-in` draws it. A test in `scripts/graph-ci/` names the files that hide one;
- what the admin and account consoles answer from their own servers, outside the route trees:
  `/auth/*`, `/actions/*` and a few downloads.

### Commands and jobs

Not every flow starts with a request. `commands-and-jobs.yaml` lists the rest: the commands an operator
runs, the background jobs, and the events the server sends to others on its own. delurio has no
source for them, so `scripts/graph-ci/commands-and-jobs.test.ts` reads them from the code. It fails
when one has no entry, and when an entry is for something that is gone. Each entry has one class:

| Class                   | For                                                                                             |
| ----------------------- | ----------------------------------------------------------------------------------------------- |
| `flows: [<flow id>, …]` | what a flow graph draws. The flow cites its code with `source:`                                 |
| `noGraph: <why>`        | one read or one write, with no steps to draw                                                    |
| `pending: <what>`       | a flow that still has no graph, and what the graph has to draw. **It may only shrink** here too |

### Code and graph change together

`graphs:claims` then reads the change itself. It fails on a `pending` entry the base branch does not
have (`claim-pending-added`), and when a line a `source:` names changed, or one right beside it, and no
file of that graph did (`graph-untouched`). An anchor without a line stands for its whole file; the
Drizzle tables are cited so. Bring the graph up to date, or, where it still describes the code, say why
on a line of its own in the pull request's description, with a reason of at least 10 characters:

```text
Graph: unchanged — the check moved to its own function, and nothing it decides changed
```

The line answers for every graph of the change, and never for a `pending` entry. CI reads the
description as it was when the run started, and a re-run reads the same one: after you edit it, push,
or close and reopen the pull request.

By hand the change is compared with `origin/main`, in `graphs:verify` too, so on a branch cut from
another one it answers for that branch's changes as well. `--base` names another revision, and
`--description` a file with the description:

```sh
pnpm nx run graphs:claims -- --base <revision> --description <file>
```

The rule is a net, not a proof: it stops a quiet change to a handler, and it cannot tell whether a
graph that changed is right. An anchor says only which line it names, so when lines move, move the
anchors of that code too: one left behind watches another line. The reviewer reads the graph's diff.

## The domain graph

`domain/` is one domain, `qauth`, in several files.

### Generated and hand-written files

Two are written from the code by `delurio extract` and **never edited by hand**:

- `entities.generated.yaml`: every Drizzle table, with its fields, refs, check constraints, and its
  unique and partial indexes;
- `schemas.generated.yaml`: every exported Zod schema of `apps/auth-server/src/app/schemas/` and
  `libs/shared/validation`, as a JSON Schema of what it takes in. What JSON Schema cannot say, such as a
  transform or a check of its own, is marked where it is: `$comment: "unrepresentable: transform"`.

`domain/domain.extract.yaml` names the modules and the naming rules. An entity is its table's name
without `oauth_`, singular, in PascalCase (`oauth_clients` is `Client`), and a ref is its column's
without `oauth_` and `_id` (`oauth_client_id` is `client`).

Every other file is a hand-written overlay. It adds what the code cannot say, such as a sensitivity, an
example, an action or a policy, and never changes what the generated part says.

### When the drift check fails

`graphs:domain-drift` compares the two generated files with the code, writes nothing, prints the
difference and fails where there is one. CI runs it, as part of `graphs:verify`, on every pull
request that touches the tables, the schemas or a package they import. It fails when a table or a
schema changed and the files did not, or when somebody edited one of them. Either way, write them again:

```sh
pnpm exec delurio extract
pnpm nx run graphs:verify
```

Read what changed in them, and commit them with the code, so a reviewer sees the change to the domain
in the same diff. The second command says when an overlay still names a field that is gone
(`overlay-unknown`), or when a new column reads like a secret and does not say
(`sensitivity-missing`): change the overlay. A secret under a new name keeps its
`sensitivity: credential` there; only a column that is gone takes its mark with it.

delurio loads the modules in a Node child of its own, with no environment, no network and no writes.
Node only leaves the types out, so a module on the way cannot hold syntax that compiles to code: an
`enum`, or a parameter property (`constructor(readonly reason: string)`). The run stops and names the
file; declare the field and assign it. `tsconfig.base.json` turns on `erasableSyntaxOnly` for every
project, so `typecheck` says it first.

### Secrets

A column that holds a secret, or a value made from one such as a hash or a ciphertext, is
`sensitivity: credential` in an overlay, delurio's word for a secret: its value is never shown, logged
or put in an example. An entity with an overlay of its own is marked there, every other one in
`domain/sensitivity.yaml`. A pull request that adds a table or a column marks what is secret in it.

A field whose name ends in `Hash`, `Secret`, `Token`, `Jwk`, `Code` or `Password`, or contains
`Private`, always says what it is: `credential`, or in its note why it is none, since delurio has no
sensitivity for a harmless field:

```yaml
Client:
  fields:
    clientSecretHash: { sensitivity: credential }
Realm:
  fields:
    revokeRefreshToken:
      note: 'not secret: a switch of the realm, true or false'
```

A secret under another name, such as `credentialData` or `ciphertext`, is the author's and the
reviewer's to see: no rule can tell.

### Actors and scopes

`domain/actors.yaml` names the callers of the three API families (ADR-019 Decision 7) and the scopes
each one holds: `admin`, `account` and `developer`. A policy names one of them as its `actor` and one
of that actor's scopes in `needs`, so an `admin` policy needs `qauth:admin:read`, `qauth:admin:write` or
`qauth:admin:security`. An OAuth or OIDC flow runs as the server for a protocol caller: the actions it
invokes are internal and need no policy, but for a dynamic registration that carries a developer's
token (`domain/client.yaml`).

### The rules of the domain

`graphs:check` holds the domain to these. Those of `scripts/graph-domain/` are the ones delurio does
not check yet; they go once it does. CI holds the graphs to them already, in that folder's test.

| Rule                                                                                                                                                       | Checked by                                                            |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| An overlay gives no value the generated part gives                                                                                                         | delurio (`domain-twice`)                                              |
| An overlay names an entity and a field the generated part has; an entity with no table is written whole, with its `required`                               | `scripts/graph-domain/` (`overlay-unknown`)                           |
| No secret is in a policy's `read`, an example, a node that shows it (`holds`, or a placeholder of its words), a flow's `response` or the answer of a route | `scripts/graph-domain/` (`secret-projected`)                          |
| A field whose name reads like a secret's is `sensitivity: credential`, or its note says `not secret: <why>`                                                | `scripts/graph-domain/` (`sensitivity-missing`)                       |
| A policy names a declared actor, and one of the scopes that actor holds                                                                                    | delurio (`policy-unknown`), `scripts/graph-domain/` (`scope-unknown`) |
| A flow invokes an action the domain has                                                                                                                    | delurio (`invoke-unknown`)                                            |
| A placeholder in a screen's words has a value, and a node's `holds` names a field the domain has                                                           | delurio (`sample-missing`, `holds-unknown`)                           |

No rule reads whether an action others call has a policy, whether its `where` keeps a caller to their own
rows, or whether its scope is of the right class, such as a write that needs a read scope. A clean check
says nothing of these: the author and the reviewer hold them to ADR-019 Decision 7.

A response is held only where it points at a field, as `Client.clientSecretHash`. A plain member such as
`code` or `refresh_token` is the protocol's value, not a field of the domain.

## Flow conventions

delurio defines the format; these are the rules QAuth adds for its own flows (ADR-021 Decision 2,
"Flow layer"). Every flow graph under `flows/` follows them.

### Flat states

`delurio-graph/0` has no nested, parallel or history states: a flow that uses them does not load.
A sub-state is a state of its own, named in camelCase like every state that is not an exit:
`askingError`, not `asking.error`. A process that runs beside another is its own flow, which this
one starts (`starts:`) or waits for (`invoke: { flow }`).

### Effects

An effect is a state with `invoke`: a domain action (`{ action: Consent.revoke }`), another flow
(`{ flow: <id> }`), or a store or service the domain graph holds no entity for
(`{ external: eventStore }`). It ends with one of two events:

- `DONE`, its success;
- `FAIL.<class>`, its failure. The class is a key under `failures.<state>`, which names the action
  (`from:`) and lists the codes the class stands for. A state with one way to fail has one class,
  such as `server` for a store error that the error handler answers with 500.

Where the effect invokes a domain action, delurio holds each code to that action (delurio's SPEC.md
§5): it is one of the action's `refusals`, an outcome the action answers itself, such as
`session_ended` from `AuthorizationCode.mint`, or one of the transport codes `network`, `timeout`
and `5xx`. A store error that the action throws rather than answers is `5xx`:
`savingConsent: { from: Consent.grant, server: [5xx] }`. A refusal is never folded into `5xx`
when the code answers it otherwise: give it a class of its own, to the exit that answers it. An
`external` effect is not held to the domain, and its class names the error the endpoint answers,
such as `server_error`.

Every effect has both: a `DONE` transition and at least one `FAIL.<class>` transition. A failure
the code answers like one of the successes still has its own transition, to that exit: a store
error after a password reset committed changes nothing for the person, so `endingSessions` of
`flows/core/password-reset` has `FAIL.store` to `recovered`.

From `flows/core/logout`, without its `title`, `description`, `say` and `source` lines:

```yaml
recordingNoSession:
  invoke: { external: eventStore }
  on:
    DONE:
      - guard: canReturn
        target: nothing_to_end.returned
      - target: nothing_to_end.page
    FAIL.server:
      target: server_error.event_store

failures:
  recordingNoSession: { from: eventStore, server: [server_error] }
```

(Two of the four `DONE` transitions are left out.)

### Protocol exits

A protocol flow, one that an HTTP endpoint answers, ends in the response a caller gets. Each
response is a final state of its own, so a test can reach every error:

- An error exit is named `<error>` or `<error>.<cause>`, where `<cause>` says why, such as
  `unauthorized_client.disabled` or `invalid_token.expired`. `<error>` is the error the caller
  reads where the response carries one: the OAuth `error`, the problem document's `code`, or the
  `error` of a `WWW-Authenticate` challenge. Some exits are named after the error they stand for
  instead: a 500 is `server_error.<cause>` though its problem code is `internal_error`; a 401 with
  a bare `Bearer` challenge is `invalid_token.<cause>`; a page or a redirect that carries no code is
  named for what it tells the caller, such as `bad_request.transaction_mismatch` or
  `sign_in_started.no_account`. Each distinct cause has its own exit, even when two causes give
  the same error: a client cannot tell them apart, a test must.
- A success exit is named after what happened, such as `signed_out` or `code_issued`, with a cause
  when two successes answer differently (`signed_out.cookie_cleared`).
- Two exits may give the caller the same response, and sometimes must: the developer portal
  answers every sign-in it cannot finish with the same redirect to `/login?failed=true`, so that
  the page says nothing of the cause. They are still separate `sign_in_failed.<cause>` exits,
  because the causes differ, and a test that sees one answer differently names the cause that
  changed. What
  makes two exits one is the same response for the same cause: the same status, error and cause,
  where the error and the cause are read from the exit's name.

These names are delurio's own form for an exit (SPEC.md §1, "Text"): a final state may be named in
snake_case, followed by its cause, and every other state is camelCase. The `schema` rule refuses a
snake_case or dotted name on a state that is not `type: final`. A page's `flow.mmd` writes the dot
as `__` (`invalid_token__dpop_bound`), since Mermaid ids take none.

A flow that a library answers rather than an endpoint, such as the sign-in engine
(`flows/core/sign-in`) or the upstream step (`flows/federation/upstream-step`), returns data to its
caller, not an HTTP response. Its exits are named in camelCase after the answer (`lockedOut`,
`failedProviderError`), and the response rules below do not apply to them.

### Responses

Every final state of a protocol flow declares the response the caller sees, as `response`, the form
delurio defines for a step with no screen (delurio's SPEC.md §2, "States"):

- `status`: the HTTP status;
- `headers`: every header the caller relies on, such as `Location`, `WWW-Authenticate`,
  `Set-Cookie`, `Retry-After` and `Cache-Control`, each as one string;
- `body`: the body's fields, or the page in words for an HTML answer.

A flow that can send the browser back to a client's `redirect_uri`, such as consent, also says on
each exit where the response sends it: `redirect: success`, `redirect: error` (to the client's
`redirect_uri` with `error`, `error_description`, `state` and `iss`) or `redirect: never` (a page
or an answer of QAuth's own), with the OAuth `code` on an error redirect and what a success
`carries`, all three on the state itself. A value that changes per request is written in
words (`the request id`); a value a client branches on is written exactly. Each exit writes its
response out in full, even where another exit's is the same: delurio reads YAML without anchors,
aliases or tags (its SPEC.md §1), and a graph that uses one does not load.

From `flows/developer/token-inspection`, with one of its body fields added:

```yaml
unauthorized.token:
  type: final
  title: Refuse a request without an access token
  source: apps/auth-server/src/app/helpers/family-token.ts:289
  response:
    status: 401
    headers:
      WWW-Authenticate: 'Bearer realm="OAuth"'
    body:
      type: https://docs.qauth.dev/reference/problem-types/#unauthorized
      status: 401
      code: unauthorized
      trace_id: the request id
```

### Structure

Every flow graph is complete:

- every state is reachable from a starting situation (delurio's rule `state-unreachable`);
- every transition is taken in some reachable situation (`transition-never-taken`);
- every state that is not final has a way out (`state-no-way-out`);
- every effect has a failure path (above; `effect-needs-failure`);
- no two exits give the same response for the same cause (above; `duplicate-exit-response`).

delurio fails each of them under `--strict`, the first and third since its 0.9.0 and the other three
since its 0.24.0, so `graphs:check` enforces all five.

A transition the code takes but no walk of the graph reaches is marked `neverTaken: <why>`, and
`check` then fails if a walk takes it after all. That marker is for a limit of the model, never for
a branch the code does not have: the registration's dispatch after a refused send
(`flows/core/sign-up`) is taken only in the round after the exit `sendCapped`, and every start of
that flow names no address yet. A branch the code keeps only as a defence is drawn reachable with a
`havoc` (below), not marked.

The fifth rule reads a library flow's exits too. Two camelCase exits are two answers only where the
data they return differs, so each exit's `response` names the field that tells them apart: the
inline verification's `burned` and `ended` both end the transaction, with the `cause` its end was
audited under (`flows/core/account-verification`); a TOTP proved and one just bound differ in the
steps the transaction verified (`flows/core/totp`).

A value the code reads again may have changed since it was last read, and the graph says so with a
`havoc` on the transition that reads it again; otherwise the branch the code takes when it changed
is drawn but never reached. The approval page reads the session and the approval again when the
ceremony page fetches the operation (`readAgain` in `flows/core/approval`), and the passkey binding
reads the account again on the round that takes the answer (`answerRegistration` in
`flows/core/passkey`). A branch kept only as a defence is drawn the same way, never left
unreachable.

### Bindings

Five bindings under `flows/core/` meet delurio's binding schema: `authorization`, `token`,
`token-exchange`, `registration-dcr` and `registration-cimd`. Their events are requests, and their
scenarios make the guards of the flow true. A guard no request can make true has a scenario that
says why (`skip`), or the header names the exits it keeps from being reached. Each extends the
shared server binding, `bindings/server.binding.yaml`, and its header says how the server must be
started for it.

The shared binding holds what is the same for every flow: the server, its stores, the clients, the
account and its sign-in. A flow's own binding adds that flow's events, states and scenarios. A guard
about the caller is made true like this, and `fixtures/flows/callers` has a scenario for each row to
copy:

| Guard                                      | In the scenario                                                                                             |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| a public client with PKCE                  | `{clients.public.id}` and `{clients.public.redirectUri}`, with `{pkce.challenge}` or `{pkce.verifier}`      |
| a disabled client                          | `{clients.disabled.id}`; `setup` runs `{clients.disabled.disable}`, `teardown` `{clients.disabled.enable}`  |
| a confidential client, client_secret_basic | `setup` keeps the header `client-authentication.mjs basic` prints; `request.headers.Authorization` sends it |
| a confidential client, client_secret_post  | `request.form` sends `{clients.post.id}` and `{clients.post.secret}`                                        |
| a confidential client, private_key_jwt     | `setup` keeps the assertion `client-authentication.mjs assertion` prints; `request.form` sends it           |
| a user with a session                      | `as: verified`; `setup` keeps the session `sign-in.mjs session` prints; `request.headers.Cookie` sends it   |
| a user without a session                   | neither                                                                                                     |

A `run` step may use what an earlier `run` printed, and never what a request kept of its answer:
delurio's engine sends the requests, from delur.io unless the replay runs with `--here`, and does not
tell the commands what it kept. What needs both, such as a sign-in, is one command. `scripts/graph-bindings/sign-in.mjs`
prints a session, or the access token of a developer, and `spend-limit.mjs` uses up a rate limit.
`scripts/graph-bindings/bindings.test.ts` holds every binding that is replayed to this.

To add a scenario to a flow, give it a `given` with one value for each variable of the flow that
starts from any value, the lines of the row above, and its `walks`: the events it sends, in order. A
guard about a client that no row has, such as one capped at a scope mode, takes a client of its own:

1. Add it to `fixtures/seed-manifest.json`, and its row to
   `apps/auth-server/src/app/admin/imports/seed-golden/graphs__fixtures__seed-manifest.json`. Never
   write a client into the database: only the seed command and the API make one the way a deployment
   does.
2. Name it in the flow's own binding. Move it to the shared one when a second flow needs it.
3. If it has a secret, read it as `{env.QAUTH_GRAPH_SECRET_<CLIENT_ID>}`, the id in capitals with
   `_` for `-`. Write no secret into a binding.

`registration-cimd` also needs a host with Client ID Metadata Documents. Its scenarios start
`apps/auth-server/src/testing/cimd-document-server.ts`, an HTTPS server whose document address
chooses the answer. QAuth fetches a document from a public address over a verified certificate and in
no other way, so CI's `wire-suite` job gives the machine a public address nobody else
answers at, makes a CA for the run and trusts it with `NODE_EXTRA_CA_CERTS`. The binding's header
has the commands.

### Replaying a protocol flow

```sh
pnpm exec delurio login
QAUTH_GRAPH_ALLOW_WRITES=1 pnpm nx run graphs:replay -- fixtures.health fixtures.callers --project <id> --here
```

has delurio's engine send each walk of the named flows to the QAuth that runs on this machine, and
holds every state it reaches to the answer the graph gives. With `--here` the engine runs on this machine
too: delurio fetches it once from delur.io, checks its signature and sends the report there. Without it
the engine runs at delur.io and reaches the server through a connection this machine opens; that is for a
machine the engine is not made for (`apps/ui-checks/README.md`, "Running a replay"). Both need an account
there and a project, whose id is `<id>`. ADR-021 allows that for the replay alone.

The target passes its arguments to `delurio replay`, and fails when a step did not match or the replay
could not run. Each flow's
`replay.md`, `replay.json` and `coverage.json` go under `.delurio/replay/`, and `delurio coverage
<flow folder> --report <coverage.json>` says which states and transitions no walk reached.

`--bound` in place of the flows' names replays every flow with such a binding, in the order they need:
the token flows first, since what `core.registration-dcr` does to the account would refuse the codes
they write. CI's `wire-suite` job runs that, on the server it starts for the wire suite.

`delurio replay` also fails for an exit that no walk goes to, such as one whose scenario says why a
replay cannot reach it (`skip`). `--bound` fails when a walk did not match, or when a flow has no walk at
all. An exit without a walk is `graphs-coverage`'s to fail on, by its name.

delur.io walks only a few replays of a workspace at once, and so many an hour. Without `--here`,
`graphs:replay` and `ui-checks:replay` wait up to ten minutes for a place, and then fail as delurio
does. In CI a replay that could not run for another reason is started once more. `--bound` also ends a
delurio that is still there half a minute after it wrote every report, which version 0.29.0 does after `core.token`, and
judges the reports.

**A replay creates users and clients and changes the realm.** Run it only against a throwaway server.
The target refuses to start without `QAUTH_GRAPH_ALLOW_WRITES=1`; `delurio replay` started by hand asks
nothing. The server answers at `http://localhost:3000`, the address the shared binding gives. The
replay and the bindings' commands, which run on this machine, read:

| Variable                      | Meaning                                                                     |
| ----------------------------- | --------------------------------------------------------------------------- |
| `QAUTH_GRAPH_ALLOW_WRITES`    | Must be exactly `1`. Confirms the server may be written to.                 |
| `QAUTH_GRAPH_DATABASE_URL`    | The server's database, for the scenarios that change it with `psql`.        |
| `QAUTH_GRAPH_REDIS_URL`       | The server's cache, for the scenarios that empty a count with `valkey-cli`. |
| `QAUTH_GRAPH_SECRET_<CLIENT>` | A client's secret, as the seed command printed it.                          |

`health` needs the first alone. For the others, start the server as the wire suite does
(`apps/wire-suite/README.md`), and once its first boot has made the realm, seed the clients and the
accounts of `fixtures/`. The seed prints each secret once; this hands them to the shell:

```sh
eval "$(DATABASE_URL="$QAUTH_GRAPH_DATABASE_URL" pnpm --dir apps/auth-server exec tsx src/seed-oauth-clients.ts \
  --manifest="$PWD/graphs/fixtures/seed-manifest.json" |
  awk '/^  [a-z0-9-]+$/ { id = toupper($1); gsub("-", "_", id) }
       $1 == "secret:" { print "export QAUTH_GRAPH_SECRET_" id "=" $2 }')"
psql "$QAUTH_GRAPH_DATABASE_URL" -v ON_ERROR_STOP=1 -f graphs/fixtures/users.sql
```

A client that exists is skipped and prints no secret; `--rotate` gives each a new one. The stores have
names of their own, so a replay never writes to the `DATABASE_URL` that a shell or an `.env` happens
to hold. A value a step reads from the environment is sent to delurio's engine when the step asks for
it, and is masked in every report, so replay with throwaway secrets only.

## UI graphs

A flow with screens has a `ui.yaml`. It names the kit its screens are drawn with, the same for every
graph, and `docs-checks` fails on one that does not:

```yaml
kit: ../../../kits/libs-ui
```

### UI rules

ADR-021 Decision 2 ("Rules") and ADR-020 §5 ask these of every screen:

| Rule                                                                                                        | Held by                                                                                  |
| ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Every control has an accessible name                                                                        | `graphs:check` (`accessible-name-missing`); `graphs:kit-check` (`kit-name`)              |
| Every control says its role, or which `native` control it is                                                | `graphs:kit-check` (`kit-role`); `graphs:check` warns (`role-missing`)                   |
| A dialog is labelled by its title: `{ labelledBy: [dialog, title] }`                                        | `graphs:check` (`dialog-labelled`)                                                       |
| A dialog says where the focus goes when it closes: `{ returnsFocus: [dialog, opener] }`, or `focus.<state>` | `graphs:check` (`focus-return`), but for an exit                                         |
| The focus goes to a node that is shown, and returns from a dialog                                           | `graphs:check` (`focus-not-shown`, `returns-focus-not-dialog`)                           |
| A destructive action reaches its effect through a `confirm`                                                 | `graphs:check` (`destructive-needs-confirm`), for an action marked `intent: destructive` |
| An event is handled in every state that shows its node enabled                                              | `graphs:check` (`event-unhandled`)                                                       |
| Every node is shown in some situation the flow reaches, or says why not (`neverShown`)                      | `graphs:check` (`node-never-shown`)                                                      |
| A step has a failure path                                                                                   | `graphs:check` (`effect-needs-failure`)                                                  |

delurio does not see all of it, and the reviewer of a graph holds the rest:

- **An action without the mark.** delurio cannot know that an action destroys something, so only one
  marked `intent: destructive` is held to its confirmation. A test of `docs-checks` fails on an action
  drawn as dangerous (`tone: danger`) that is neither marked nor the answer in a dialog; for any other,
  the reviewer asks for the mark.
- **What is pressed on an exit.** delurio follows a press from a state that shows the action and handles
  its event. Six screens of the account console have none: `console-account-deletion`,
  `console-connected-apps`, `console-linked-sign-ins`, `console-passkeys`, `console-security-log` and
  `console-sessions` end in the loaded page, an exit, and take what is pressed on it from `idle`. The
  actions there that open a question are marked, but `destructive-needs-confirm` does not reach them.
  A flow that skips the question altogether still fails, as the question is then `state-unreachable`;
  one that also keeps a way around it does not.
- **A dialog that closes into an exit.** `focus-return` asks nothing there. The dialogs of those six
  screens and of `console-authenticator-app` close only into exits, and so do the admin console's
  dialogs that show a secret once, so one with no `returnsFocus` is not reported.

One action ends something with no question: End session on the account console's sessions page ends the
chosen session at the first press, as the app does. It is not marked, and no rule reports it.

A dialog whose closing loads another page, such as the one that shows a new client's secret, has no
`returnsFocus`: no node of this flow is left to take the focus.

delurio reads a `returnsFocus` on every way the dialog closes while the node is still drawn, and has
no edge for one way alone, so a replay holds it after the confirm too. A dialog whose confirm leaves
the opener on the page and gives the focus to what the page says has none: `focus.<state>` names what
takes the focus in each state the dialog closes into, the opener after Cancel and Escape. Where a
flow no replay walks yet still has the edge, a comment above it says that it is true of Cancel and
Escape only.

The review of a change in the admin console is no dialog, and follows one rule on every page
(#1846). It takes the focus when it opens: `focus.<state>` names the review's heading, or the block
around it. Back to editing gives the focus to the button that opened the review, or, where the page
no longer draws that button or keeps it disabled, to the heading of its section. A review that
closes because the page is out of date gives it to the message that says so. The Back button says
this with its `whenGone`, where `focus.<state>` does not say it already. `opener` works for a dialog
only, so where two buttons open the review, the graph draws the Back button once for each, by the
change it is of. Where more do, a comment above the Back button says it instead.

A dialog that stays open while its change runs, or while the page leaves for a sign-in or a sign-out
after it, as every dialog of the account console does, is drawn in those states too, with the controls
the app turns off there in `disabledIn`. Left out of such a state, it would read as closed there, with
nothing to hold the focus.

`apps/ui-checks/fixtures/replay/graphs/revoke-consent` is ADR-021's worked example, and
`apps/docs-checks/src/graph-ui-rules.test.ts` breaks one rule in each of its copies and holds that
delurio names it.

### Intents

ADR-021 gives an action one of four intents. delurio's words for them are `confirm`, `destructive` and
`dismiss`, with `secondary` for the rest, and `tone` says how a node looks. QAuth's map to them so:

| QAuth's intent | In `ui.yaml`                        | What it is                                                                                                     | Drawn as `Button`'s                               |
| -------------- | ----------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| primary        | `intent: confirm`                   | the action a page is for: Continue, Save changes                                                               | `default`                                         |
| confirm        | `intent: confirm`                   | the answer that lets the action of a dialog or a review run                                                    | `default`, or `destructive` with `tone: danger`   |
| destructive    | `intent: destructive`               | opens the question, or the review, of an action that removes, ends or refuses something: Delete, Remove access | `secondary`, or `destructive` with `tone: danger` |
| dismiss        | `intent: dismiss`                   | leaves without acting: Cancel, Back to editing                                                                 | `outline`                                         |
| none of them   | `intent: secondary`, or no `intent` | every other action                                                                                             | `secondary`                                       |

The control that opens the question is `destructive`, never `confirm`, and the answer that lets the
action run is `confirm`, with `tone: danger` where it is drawn so. That is what
`destructive-needs-confirm` reads: from a `destructive` action, no way reaches the action's step
before a `confirm` is pressed. A page's primary action carries the same word as an answer, so it
never leads straight to a destructive effect.

### The kit

`kits/libs-ui/` is a delurio kit (delurio's SPEC.md §8): one template per component a UI graph uses,
the words of the intents and the tones, and the CSS, all data. `graphs:check` fails when a graph uses
a component, an intent or a tone the kit has no answer for (`kit-uncovered`).

Its colours, sizes and fonts are the tokens of `libs/ui`. `tokens.json` is a copy of
`libs/ui/src/tokens/tokens.json`, and `dark.json` holds its dark values, which delurio reads from a
file of their own. They are copies because delurio's hosted check reads `graphs/` alone. After a
token changed, write both again, or CI fails:

```sh
pnpm nx test docs-checks -- -u
```

A template can lose what the component has: a button drawn as a `<div>`, a field without its label.

```sh
pnpm nx run graphs:kit-check
```

draws every state of every UI graph with the kit, opens it in Chromium, and compares the
accessibility tree with the graph: each node must have the role (`kit-role`), the accessible name
(`kit-name`), the words (`kit-text`) and the disabled state (`kit-disabled`) the graph gives it. A
dialog is not held: delurio draws it as its screen, with no element of its own. delurio draws the
screens and says what to expect; `scripts/graph-kit/` opens them and compares, as delurio's published command line
has no `kit check` yet, and goes once it has one. It needs the browser `apps/ui-checks` pins:
`pnpm --dir apps/ui-checks exec playwright install chromium-headless-shell`.

It checks the kit against the graphs, not the app: the replay of the graphs on the running pages
(below) and `ui-checks` do that.

### Bindings of a flow with screens

A replay opens the app in a browser, walks the flow, and holds each screen to `ui.yaml`. The flow's
`binding.yaml` says how: it extends `bindings/apps.binding.yaml`, which has the apps' addresses, the
browser's settings, the accounts and the events that end a step, and adds the flow's own scenarios.
The sign-in and sign-up flows under `flows/core/`, `core.select-account`, `core.authorization` and
`core.account-end` among them, are bound to the pages of the ceremony app on its check server. The
flows under `flows/account/` that change something on a page of the account console are bound to the
console on its own check server, signed in to a fake realm (`bindings/account-console.binding.yaml`),
the flows under `flows/developer/` with screens to the developer portal in the same way
(`bindings/developer-portal.binding.yaml`), the flows under `flows/admin/` with screens to the admin console
(`bindings/admin-console.binding.yaml`),
and the worked example to a page of its own (`apps/ui-checks/fixtures/replay`), which extends
`bindings/effects.binding.yaml`. A flow with screens is bound to a browser alone: delurio refuses to
replay it over HTTP.

A replay walks the main story and the way to each exit, and nothing else. An exit no scenario leads to
is reported and does not fail the replay; `graphs-coverage` counts it as not reached. What the server
does in such a flow is walked by a flow test, on the real server; the replay proves the pages.

- **Locators.** A node is found by the role and the accessible name `ui.yaml` gives it. Where those do
  not find it, mend the page or the graph first. A locator by test id, CSS or `frame`, an element id
  included, is for what QAuth does not draw, and a comment on its line or above it says why; a test of
  `ui-checks` fails on one that does not.
- **A step the server takes.** A state with `invoke` is on the screen only while the request runs, and
  its failure only when the request fails. The state's `call` names that request: delurio holds it until
  the screen is checked, then lets it go, and `fail` says how it fails on a walk through `FAIL.<class>`.
  Without `call` the replay passes through the state and does not look at it, and the state gallery
  leaves it out. The effect stub (`apps/ui-checks/effect-stub`) can stand in for the API. It answers with
  the examples of the domain, so an action it is to answer has a `route`, and the entity it returns an
  example.
- **Running it.** `pnpm nx run ui-checks:replay` runs delurio's engine, at delur.io or, with `--here`, on
  this machine; it needs a project and a sign-in there. `apps/ui-checks/README.md` ("Replaying the UI graphs") has the
  commands, what is sent, and the walk every pull request gets without an account.
- **Its pictures.** `pnpm nx run ui-checks:gallery` captures each state the binding reaches, in light and
  dark, on a phone and on a desktop, and scans it for WCAG 2.2 AA (`apps/ui-checks/README.md`, "The state
  gallery"). A binding that names `gallery.baseline` is held to the pictures there.

### Walking a flow in a test

A test walks a flow with `@qauth-labs/shared-testing/flow-walk` where no replay can: a background job,
an engine that answers its caller with data, a failure or a race nobody can cause from outside, and the
server's side of a flow with screens.

```ts
// outside replay: a background delivery, which answers no request
const { id, walk } = flowWalks('core/backchannel-logout');

await walk(
  {
    given: { answer: 'refused' },
    events: ['DONE', 'FAN_OUT', 'ATTEMPT'],
    ends: 'refusedByApp',
  },
  async () => {
    // make it happen in the real code, and return what that code answered
  }
);
```

The test names what differs from the main story's `given`, the events and the end. The graph says which
states and transitions that is, and a plan it does not agree with fails. The walk counts as reached only
when the returned answer is the `response` of the last state, and where a flow answers nothing the test
asserts what was written. So a test never lists what it reached, and cannot claim an end it did not get
to. Break the real thing, not the code under test: a row another request changes, a write the database
refuses, a signer that is down.

What a person does on a page alone, such as going back in a wizard or cancelling a dialog, is walked in a
`*.browser.test.tsx` with `flowWalks` of `@qauth-labs/shared-testing/flow-walk-browser`, given `commands` of `vitest/browser`: the same `walk`, on
the real page in Chromium. The server functions the page calls are stubs there; what the real server answers
is walked by a test of its own.

`pnpm nx run graphs:flow-tests` runs every test that is named `*.flow.*test.ts(x)` or imports either (the
integration suites among them need Docker, and the browser tests the pinned Playwright's Chromium) and leaves
the `delurio-coverage/0` reports in `dist/flow-reports`. A test that walks through a helper of its app is
found by its name alone.

## Navigation graphs

An app's pages, the ways between them and who may open each are in `nav/<app>/nav.yaml` (delurio's
SPEC.md §6). The admin console and the account console have one.

- **The `title` of a page the app draws is its document's title**, without the console's name after it, so
  a browser tab, a history entry and the graph say the same.
- **A tab that loads the page again is a page of its own.** Its title names the tab, then the page:
  `Credentials · Account`. No two pages share a title (`same-title`; WCAG 2.2, 2.4.2 Page Titled).
- **A link's `label` is the words the app gives it.** A link whose words are data, such as an account's
  name, has none to give: the label says what it is and, in brackets, the title of the page it opens, as
  in `An account's name (Overview · Account)`.
- **What picks a realm is a `picker`**, not a link: the realm selector, and Live and Sandbox beside it.

### Links named differently from their page

`graphs:check` warns, and does not fail, where a link and the title of the page it opens differ, neither
holding the other word for word (`words-differ`). Rename the link or the page where a person would be misled,
and correct the graph where it does not say what the app does. A difference that is right goes in this
table with its reason, because delurio has no way to accept one in the graph
([delurio-labs/delurio#143](https://github.com/delurio-labs/delurio/issues/143)). A test of `docs-checks`
fails on a warning of a navigation graph that is not here, and on a row that delurio no longer reports.

| Graph             | Link or button                     | Opens                    | Why it is right                                                                                                                                                                                      |
| ----------------- | ---------------------------------- | ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account-console` | “Add a passkey”                    | “Sign in”                | The button on Passkeys leads through the realm's sign-in, which adds the passkey and comes back. The person comes to add a passkey, not to sign in.                                                  |
| `account-console` | “Link an account, or Add a wallet” | “Sign in”                | The buttons on Linked sign-ins lead through the realm's sign-in in the same way.                                                                                                                     |
| `account-console` | “Add a passkey”                    | “Passkeys”               | The links on Recovery codes and Linked sign-ins name what the person needs next. The page they open has a block of that name.                                                                        |
| `account-console` | “Go to account deletion”           | “Delete your account”    | The words say that the link opens a page and deletes nothing itself. The heading above it is the page's title.                                                                                       |
| `admin-console`   | “See what this webhook sent”       | “Deliveries · Webhook”   | The link below a webhook's settings says what the tab shows. The tab itself is named Deliveries.                                                                                                     |
| `admin-console`   | “The realm's agent types”          | “Clients”                | The link opens the clients page narrowed to the agents. An agent type is a client, and the page keeps its title.                                                                                     |
| `admin-console`   | “Brute force”                      | “Brute-force protection” | The menu names its settings pages in short, and only the hyphen keeps the title from holding these words.                                                                                            |
| `admin-console`   | “All identity providers”           | “Identity providers”     | The link does hold the title. delurio makes the `I` of “Identity” a small letter as Turkish does, a dotless `ı`, though the graph's `locale` is `en`, and so finds a difference where there is none. |
