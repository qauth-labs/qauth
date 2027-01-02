---
title: Testing
description: The five tiers — unit, testcontainers integration, the repo-wide coverage gate, the documentation invariants, and the black-box wire suite — what each can and cannot catch, how to run them, and the two caching lessons this repo learned the hard way.
sidebar:
  order: 4
lastVerified: '2026-12-23'
---

QAuth has three test tiers, a fourth that guards this documentation site, and a fifth that tests
the built server from outside, over HTTP. Knowing what each one **cannot** catch matters more than knowing what it can, because the gaps are where the two
worst incidents in this repo's history came from: a suite that passed while running zero tests,
and a schema change no unit test could see.

| Tier                 | Command                                                           | Runs in CI                     | Catches                                                                 |
| -------------------- | ----------------------------------------------------------------- | ------------------------------ | ----------------------------------------------------------------------- |
| Unit                 | `pnpm exec nx run-many -t test --all`                             | the `affected (test)` job      | Handler and helper logic, in isolation                                  |
| Browser              | `pnpm exec nx test ui`                                            | the `coverage` job             | What a component does in a real browser: layout, focus, input, submits  |
| Integration          | `pnpm exec nx run infra-db:test-integration`                      | the `integration` job          | Real Postgres DDL, migrations, repositories                             |
| Repo-wide coverage   | `pnpm exec vitest run --config vitest.unit.config.mts --coverage` | the `coverage` job             | Coverage regression across the whole fast suite                         |
| Documentation guards | `pnpm exec nx test docs-site`                                     | part of the unit tier          | Drift between this site and the tree it describes                       |
| Docs checks          | `pnpm exec nx test docs-checks`                                   | part of the unit tier          | Generated pages and docs links out of step with the libraries           |
| Wire suite           | `pnpm nx run wire-suite:run`                                      | the `wire-suite` job           | What a client sees over HTTP from the built image                       |
| Flow graphs          | `pnpm nx run graphs:verify`                                       | the `affected (verify)` job    | A flow graph out of step with its rules, its kit or the code it cites   |
| Stable surface       | `pnpm stable-surface`                                             | the `stable-surface` job       | A surface out of step with the code or the last release                 |
| Migration policy     | `pnpm exec nx run infra-db:migration-policy`                      | the `affected (typecheck)` job | A destructive or edited migration ([policy](/extend/migration-policy/)) |
| Upgrade grants       | `node scripts/upgrade-grants/check.mjs`                           | the `docs-checks` job          | A new grant with no line in the [upgrade guide](/operate/upgrades/)     |
| Since versions       | `node scripts/since-versions/check.mjs`                           | the `docs-checks` job          | A key or event that names a release without it                          |

## Tier 1 — unit

The fast suite. Vitest, no containers, no network. Every project has an inferred `test` target
(`nx.json:174`), so `pnpm exec nx test auth-server` runs one project's suite and
`pnpm exec nx run-many -t test --all` runs all of them.

Root config: `vitest.config.mts`. Each project's own `vitest.config.mts` merges it, which is why
`nx.json:243` lists the root config under `sharedGlobals` — a change to the exclude globs or the
coverage thresholds must invalidate every project's cached `test` result, and the inferred targets
do not list it themselves.

### Browser tests

A test that needs a page is named `*.browser.test.ts` or `*.browser.test.tsx` and runs in headless
Chromium, through Vitest Browser Mode. The UI projects have them: the design system (`libs/ui`), the
two consoles, the ceremony app and the developer portal. Each one's `vitest.config.mts` names two
projects, `node` and `browser`, and `nx test` runs both; `vitest.browser.mts` at the root holds the
settings the browser projects share. Install the pinned browser once, and again when Playwright moves:

```bash
pnpm exec playwright install chromium-headless-shell
pnpm exec nx test account-console                      # both projects
pnpm exec nx test account-console -- --project browser # the browser tests alone
```

- **Render with `vitest-browser-react`, find by role and accessible name, act with `userEvent`** from
  `vitest/browser`. The input is the browser's own: a covered or disabled button cannot be pressed.
- **Retry, never read once.** `await expect.element(locator).toHaveFocus()` and `expect.poll` wait for
  the state; React has not rendered yet when a press returns.
- **Never patch the DOM to make a component run.** The app's stylesheet is loaded, so elements have
  their real size and place.
- **A page that leaves would end the run.** `holdNavigations()` from `@qauth-labs/ui/testing` holds
  every link, posted form and `location` change a test starts, and lists where each one was going.
- **Pass configuration in.** The code under test takes what it reads of the deployment as an argument
  (`AuthServerClient` in the developer portal), so a test needs no mock of a configuration module.

These tests load one component at a time. Whole pages, with their accessibility and phone
layout, are `apps/ui-checks`' subject, against the built apps. Screenshots are compared for `libs/ui`'s
components only, on the component gallery's pages. The state gallery (`nx run ui-checks:gallery`) captures
each state the flows' bindings lead to, and compares only the fixture page it is proven on.

### The honest limitation

**`apps/auth-server`'s route tests do not boot the app.** Read one before you trust one — take
`apps/auth-server/src/app/routes/oauth/revoke.test.ts`. It mocks the environment module wholesale
(`apps/auth-server/src/app/routes/oauth/revoke.test.ts:62`) and builds a hand-written stand-in for
the Fastify instance (`apps/auth-server/src/app/routes/oauth/revoke.test.ts:84`) whose
`withTypeProvider().post()` simply captures the handler function so the test can call it directly.
Repositories, the password hasher, and the JWT utilities are all `vi.fn()` stubs.

That design is fine for what it targets — it makes handler logic testable without Postgres, Redis,
or a valid environment — but be clear about what it therefore does **not** verify:

- **Nothing about `app.ts`'s composition.** Plugin registration order, content-type parsing, the
  active error handler, whether rate limiting applies to the route — none of it is exercised. This
  is not hypothetical: issue [#365] was a real ordering defect that left the application's error
  handler unreachable from every route, and this tier reported green throughout, because each test
  composes its own instance correctly before testing it. See
  [Request lifecycle](/extend/architecture/#the-error-handler) for the mechanism and for two
  further ordering claims in that file that are not what they appear.
- **Nothing about schema validation.** The stub never runs Fastify's validator, so a route's Zod
  `schema` is not applied to the payload the test passes in.
- **Nothing about the real environment schema.** `vi.mock('../../../config/env')` replaces it with
  an object literal, so a new required variable does not fail these tests.

The [wire suite](#tier-5--the-wire-suite) is the one tier that sees none of these stand-ins: it
talks to the image CI builds, over HTTP.

There are two stronger patterns in the tree, and the difference between them is worth knowing:

- **A real `Fastify()` instance, composed by the test** — for example
  `apps/auth-server/src/app/routes/oauth/signature-verification.test.ts`, which registers `formbody`
  and the JWT plugin so it can exercise the same parsers production wires up. Better than a stub,
  but it still only proves the wiring the test itself built.
- **The real assembled app** — the pattern [#365] introduced as
  `apps/auth-server/src/app/error-handler-wiring.test.ts`. It boots the actual application
  composition, asserts a property of it, and is mutation-checked so it fails if the registration
  order regresses. It also pins the two orderings with no runtime signal — `rateLimitPlugin` before
  the route sweep, and `errorHandler` before `cors` — by reading the registration order out of
  `app.ts` itself.

When you add a test whose subject is _wiring_ rather than _logic_, the second pattern is the one
that caught #365; the first would not have. `formbody`'s ordering requirement is guarded the second
way: the assembled app's form-encoded `/oauth/token` tests answer `415` when it is registered after
the routes.

[#365]: https://github.com/qauth-labs/qauth/issues/365

### Shared test vectors

`test-vectors/` holds language-neutral test vectors
([ADR-018 §6](/reference/records/adr/018-1-0-scope-and-stability/#6-sdks-and-the-rust-core)):
plain JSON files of cases, each an `input` and the `expected` result. Every SDK runs them, in
whatever language it is written, and the server's unit tests run them against its own code. The
first files cover PKCE S256 (`libs/server/pkce`), the RFC 9068 access token checks
(`libs/server/jwt`), `act` chain reading with the delegation depth cap
(`apps/auth-server/src/app/helpers/agent-audit.ts`), and Standard Webhooks signatures. The server
has no webhook signer to run the last file against, so the vector library checks it with
`node:crypto` in the meantime.

A test reads a file with `loadVectors(id)` from `@qauth-labs/shared-test-vectors` and rebuilds each
case's whole `expected` object from the code under test, so a wrong value anywhere in a case fails
that case. `pnpm exec nx run test-vectors:validate` checks every file against the `qauth-vectors/1-rc.0`
format. The `test-vectors` project's `test` target depends on it, so it runs in this tier.

Every SDK in `libs/sdk/` names the vector files it runs in its `vectors/claims.json` and runs them
through its adapter, one function per file from a case's `input` to the SDK's outcome.
`@qauth-labs/resource-guard` runs the access token checks, its Bearer challenges, its RFC 9728
metadata document and its scope checks this way. The SDK vector test in `libs/shared/test-vectors`
fails an SDK that claims a file its adapter cannot run, and names each failing case by its id and
the values that differ. The `client/` files, for redirect login and token requests, wait for the
Node SDK; until then readers written from their descriptions check them. The validator also scans
every file for a key that is not a throwaway test key.

The post-quantum files under `test-vectors/pqc/` (the parallel hybrid JWS, ML-DSA keys as `AKP`
JWKs, and the experimental composite JWS) are checked by more than one implementation, every case:
`libs/shared/test-vectors` with OpenSSL through `node:crypto`, and `tools/pqc-interop`, a Go program
on the standard library that shares no code with QAuth's ML-DSA backends, runs them in its `go
test`. The hash-based signature of the parallel hybrid JWS's `v1-rc.1` cases, which OpenSSL signed,
is checked by `@noble/post-quantum` in `libs/core/crypto` and by the CIRCL module in the Go program
(#1247). The native ML-DSA backend, where its addon is built, checks the ML-DSA-65 and ML-DSA-87 `AKP`
keys and the parallel hybrid signatures, and no composite case. Each file's `source` records which
implementations check which cases, and in which CI job.

Vectors are append-only: changing a case's expected result takes a new case id. The
[`test-vectors` README](../../../../../../test-vectors/README.md) describes the format, how a reader
in another language uses the files, and the versioning rule;
[`SDKS.md`](../../../../../../test-vectors/SDKS.md) beside it says how to add an SDK or a vector.

## Tier 2 — integration (testcontainers)

```bash
pnpm exec nx run infra-db:test-integration
# or, directly:
pnpm test:integration
```

Defined at `libs/infra/db/project.json:8`, running `vitest.integration.config.mts`, which includes
only `**/*.integration.test.ts` and allows 60s per test for a cold image pull. Every project with
such suites carries its own `test-integration` target; `libs/infra/db` (repositories and migration
suites) and `apps/auth-server` hold most of them. Since #240 the auth server's E2E suites boot the
real server against testcontainers Postgres **and** Redis.

Files run side by side, on servers the config's global setup
(`libs/shared/testing/src/integration-global-setup.ts`) starts once per `vitest` run: a Postgres
server per worker slot, each with a template database migrated once, and one Redis server. Each file
gets a database of its own (a copy of the template, or an empty one for a suite that applies
migrations itself) and a pair of logical Redis databases, so no file sees another's rows or keys.
Postgres is per slot rather than one server for the run because a server's transaction horizon spans
its databases and the event store reads it. A suite that stops a server or creates roles asks for a
private container (`privateContainer`). `QAUTH_INTEGRATION_WORKERS` sets how many files run at once:
3 on CI by default, half the cores (at most 4) locally. The
[`shared-testing` README](../../../../../../libs/shared/testing/README.md#docker-integration-testing)
has the details.

**This is the only tier that exercises real DDL, and that is not a nice-to-have.** The comment
above the `integration` job in `ci.yml` states the reasoning better than a paraphrase would:

> The `affected` and `coverage` jobs above can never exercise real DDL: every unit suite mocks the
> repositories, and both vitest.config.mts and the coverage gate exclude `*.integration.test.ts`.
> So the testcontainers suites are the ONLY assertion that the generated migrations produce the
> schema the code expects — e.g. that `authorization_codes.state`/`.nonce` are unbounded `text`
> and not the varchar(255) that broke long opaque `state` (#316). Left unwired, a lost migration
> file or a re-narrowed column would sail through a fully green CI.

Both exclusions it names are real and worth seeing for yourself: `vitest.config.mts:36` keeps these
suites out of the fast run, and `vitest.config.mts:77` keeps them out of the coverage report. A
migration that never got committed, or a column quietly re-narrowed by a schema edit, produces no
failure anywhere else.

### It cannot pass vacuously

Locally, an integration suite skips when Docker is not running. On CI it does not: inside
`requireDockerOrSkip` there is a CI branch that throws instead of skipping
(`libs/shared/testing/src/lib/pg-testcontainer.ts:407`), with a message explaining that skipping
"turns the run into a green no-op". The `integration` job in `ci.yml` runs on
a GitHub-hosted runner, which ships a Docker daemon, so the throw is unreachable in practice — it
exists so that a runner _without_ one fails loudly instead of reporting success.

The job is affected-scoped by task: like every `nx affected` run, it runs each `test-integration`
task whose inputs a change reaches, so a schema, migration, or repository change runs it. A pull
request that changes only docs runs no suite, since no `test-integration` input names a docs file.
The inputs are the `integration` named input in `nx.json`, plus what a project's suite reads beyond
it, named in that project's `project.json`. A suite that starts reading a file outside them, such as
a published document or another app's source, must name the file there too, or a change to that
file alone will not run the suite.

Six runners share the suites. Three run the affected projects' `test-integration` with a shard of
the files each (`QAUTH_INTEGRATION_SHARD`, which `vitest.integration.config.mts` reads), so every
file runs exactly once. The other three share the projects that start whole deployments with Docker
Compose (`consoles-e2e`, `distributed-e2e` and `examples`), split by the same variable. The
`integration` check passes when all six do. To run
one shard locally, set the variable: `QAUTH_INTEGRATION_SHARD=2/3 pnpm exec nx run auth-server:test-integration`.

## Tier 3 — the repo-wide coverage gate

```bash
pnpm exec vitest run --config vitest.unit.config.mts --coverage
```

`vitest.unit.config.mts` runs every project's unit tests at once, the browser tests included. It is a
file of its own because each project merges `vitest.config.mts`.

Thresholds live in the root config at `vitest.config.mts:86` — statements 70, branches 55,
functions 65, lines 70 — and the comment there is explicit that they sit comfortably below today's
numbers so the gate passes now and fails on a real regression, to be ratcheted up as the
container-backed suite grows.

CI runs this in its **own job**, `coverage`, and has no job for the
per-project `test` targets: this one run holds every one of those tests, under the same settings.
Two runners share its files, and the job merges their reports, so
the threshold is evaluated once across the whole fast unit suite rather than per project. Running
`nx affected -t test` locally therefore tells you nothing about the gate; run the command above
before assuming a large deletion is safe.

## The two caching lessons

Both are about Nx's cache, and both are re-breakable by an edit that looks like tidying.

### #285 — `nx test` passed while running zero tests

`nx.json:257` carries the post-mortem in full:

> #285: this was `["sharedGlobals"]`, dropping Nx's built-in `{projectRoot}/**/*` entry. Every
> `default`-hashed target (test, build) therefore hashed only ci.yml and ignored the project's own
> sources, so a cached green `test` result was replayed even after a failing spec was added. Keep
> `{projectRoot}/**/*` first — it is what makes a source edit invalidate the task.

The fixed value is at `nx.json:263`. The failure mode is the dangerous kind: nothing errors,
nothing warns, and the output says the target succeeded — because it did, once, before your code
existed. If you ever see a suite pass suspiciously fast after a change you expected to break it,
re-run with `--skip-nx-cache` before concluding anything.

### The docs-site target's extra `inputs`

`apps/docs-site/project.json:32` overrides the inferred `inputs` array, and the description at
`apps/docs-site/project.json:49` explains every entry. The short version: several of this
project's guards read files **outside** `apps/docs-site` at runtime — `README.md`, `docs/*.md`,
the auth-server route tree, and (coarsely) every `.ts` file under `apps/` and `libs/`. Nx hashes
only what a target declares, so without those declarations, editing the thing a guard checks left
the hash unchanged and Nx replayed a stale cached pass.

Two things to know before touching that array:

- **Setting `inputs` on an already-inferred target replaces the inferred array rather than merging
  into it.** The first six entries are the inferred defaults re-declared, not additions. Delete one
  and its whole category of input silently stops being hashed.
- **A blanket workspace-wide glob was rejected deliberately.** Hashing every file in the workspace
  would also hash `dist/` and `coverage/`, for no benefit an anchor could ever point at.

## Tier 4 — the documentation invariants

`apps/docs-site/src/invariants/` holds four guards that run as part of the ordinary unit tier
(`pnpm exec nx test docs-site`). They are not documentation _about_ the docs — they are executable
assertions that this site has not drifted from the tree.

| Guard               | Entry point                                              | Fails when                                                                      |
| ------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------- |
| Link resolution     | `apps/docs-site/src/invariants/link-resolution.ts:185`   | A link points at a route, heading anchor, or repository file that is not there  |
| `path:line` anchors | `apps/docs-site/src/invariants/anchor-validity.ts:85`    | A quoted `path:line` names a missing file, or a symbol quoted beside it is gone |
| Endpoint coverage   | `apps/docs-site/src/invariants/endpoint-coverage.ts:127` | The route tree, `openapi.json`, and the API reference page disagree on paths    |
| Status claims       | `apps/docs-site/src/invariants/status-claims.ts:21`      | Prose calls a feature unbuilt while its evidence path exists on disk            |

### What they protect

Each one closes a specific class of rot:

- **Links** rot when a page is renamed or a heading is reworded. The guard resolves internal links
  against the real content tree, including heading anchors, and resolves repo-relative links
  against the filesystem.
- **`path:line` anchors** rot when a file is renamed or a function is deleted. The guard checks the
  file exists and, when a plain identifier is quoted immediately beside the anchor, that the symbol
  still appears in it.
- **Endpoint coverage** rots in both directions — an endpoint added to the spec but never
  documented, or a documented endpoint removed from the spec.
- **Status claims** rot when a feature ships and the prose describing it as future work does not
  get updated. The guard works from an evidence table (`apps/docs-site/src/invariants/status-claims.ts:21`)
  mapping a feature to paths whose existence proves it shipped — deliberately not a list of
  forbidden sentences, because "a sentence list rots the moment prose is reworded, while a path
  either exists or it doesn't".

### What they do not protect — read this before trusting a green run

These are the limits **by construction**, not gaps waiting to be filled:

- **They only reason about this repository.** Every check bottoms out in "does this path exist in
  the tree" or "does this route exist on this site". A claim about how an **external** tool
  behaves — a client library's defaults, a browser's cookie policy, what a specification requires —
  has nothing in the repo to check it against and is outside their reach entirely. Those claims are
  carried by `lastVerified` and human review, nothing else.
- **Line numbers in anchors are not checked.** `apps/docs-site/src/invariants/anchor-validity.ts:81`
  says so directly: they "drift on every unrelated edit above them, and a guard that fails on
  innocent edits gets disabled". A wrong line number survives a green run silently — so when you
  write one, open the file and count. This has already produced a round of corrections on another
  lane.
- **Endpoint coverage proves path-set equality only.** The guard's own comment at
  `apps/docs-site/src/invariants/endpoint-coverage.ts:144` states that the HTTP method is matched
  only to be skipped and never captured, so `` `GET /oauth/revoke` `` would satisfy the check for a
  POST-only endpoint exactly as well as the correct method. It also "cannot tell a real explanation
  from a passing mention": a path named once in a see-also list counts as documented. What legs 2
  and 3 prove, per `apps/docs-site/src/invariants/endpoint-coverage.ts:152`, is that the **set** of
  path strings on the reference page equals the **set** of path keys in `openapi.json` — real
  anti-rot value, but not a correctness check on what the page says about any one of them.
- **`lastVerified` is recorded, not enforced.** Nothing fails when it goes stale; the Reference
  lane's status page surfaces the oldest date instead. See
  [the frontmatter contract](/extend/frontmatter/).
- **`unbuiltClaims: true` disables the status guard for a whole page.** It is a narrow escape hatch
  for pages that legitimately describe something unbuilt, not a way to silence an inconvenient
  failure.

### If a guard fails on your page

The failure message names the page and the offending link, anchor, or phrase. Fix the **content**,
not the guard. If you genuinely believe the guard is wrong rather than your page, that is worth
raising as its own issue — bending content to satisfy a guard has already produced one real defect
in this site's history, and a guard nobody trusts gets deleted.

## Tier 5 — the wire suite

```bash
pnpm nx run wire-suite:run    # against a running server; setup in apps/wire-suite/README.md
```

`apps/wire-suite` talks to a **running** QAuth over HTTP and nothing else. It guards the
wire-level stability promise of [ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/):
the contract is what a client sees on the wire, whatever the server is written in.

The `wire-suite` CI job builds the auth-server and migration-runner
images from the pull request, starts them with Postgres 18 and Redis 7, seeds the clients in
`apps/wire-suite/seed/clients.json`, and runs the suite with the rate limits raised. It is not
affected-scoped, for the same reason as the image smoke test: almost any change can break the
image. Its JSON report joins the unit suite's in the spec-conformance matrix, so a wire test that
cites a registered spec section counts as evidence for that row. On the same server the job then has
delurio replay the protocol flows that have a binding, which holds each state to the answer its flow
graph gives (`graphs/README.md`, "What CI runs").

Before that the job starts the same image a second time, with `AUTHORITY_TREE_ENABLED=true` and a
database and a Redis database of its own (`scripts/authority-tree-server/server.sh`), and runs the
suite's Vitest project `authority-tree` against it: what agents are given and refused, as a client
meets it. The first server shows what a default deployment hides, so the two never share a run. The
project refuses a server that does not advertise `authorization_details_types_supported`, and its
report joins the matrix too.

Four rules keep it honest:

- **It shares no code with the server.** `nx lint` fails an import of any workspace project into
  the suite, and an import of the suite from anywhere (`scope:wire-suite` in `.oxlintrc.json`).
  A helper used on both sides could carry the same encoding bug and hide it.
- **It refuses to start without `QAUTH_WIRE_ALLOW_WRITES=1`**, because it registers users and uses
  clients on the server it targets.
- **Its `*.wire.test.ts` files never run in the fast tier.** The root config excludes them; only
  `apps/wire-suite/vitest.wire.config.mts` includes them. The suite's own unit tests — the
  configuration guard and the helpers — run with Tier 1.
- **Every stable operation has a wire test.** A wire test's `describe` or `it` title carries the
  operation it checks, as the published OpenAPI document lists it: `[POST /oauth/token]`. After
  the run, `scripts/wire-coverage.mjs` fails when a stable operation has no passing test that tags
  it. An experimental operation is exempt, and so is a stable one that
  `apps/wire-suite/exempt-operations.json` lists with a reason and an issue; that list may only
  shrink, and CI fails a pull request that adds to it. Before any server runs, a unit test,
  `apps/wire-suite/src/operation-coverage.test.ts`, fails when an `/oauth/*` or `/.well-known/*`
  operation has no `call('METHOD /path', …)` in any wire test, and when one of the Authority Tree's
  own routes, which are experimental, has no tagged test in `suites/authority-tree/`.

What it cannot catch: anything a client cannot observe. It sees responses, not the database or
the logs, so a write that should not have happened, or a secret in a log line, is outside it.

## The stable-surface guard

The `stable-surface` CI job keeps the files that carry the ADR-018 §5 stability promise in step with
the code and with the last release. It regenerates every surface registered in
`stable-surface/surfaces.json` — today the auth server's OpenAPI document, exported once under
default flags and once with every route switch on — and fails when:

- a committed copy differs from what its generator writes;
- an OpenAPI operation has no `x-qauth-stability`, an operation only a switch registers is not
  `experimental`, or the default-flag export has an `experimental` operation at all;
- a stable surface breaks since the latest release tag — a removed operation or response field, a
  new required request field, a narrowed enum, a changed type, a new required scope — and
  `stable-surface/approved-breaks.json` does not approve that exact change.

`stable-surface/README.md` defines a break in full and says how to register a surface and how to
approve a break. Experimental operations are never compared.

## Before you open a pull request

```bash
pnpm exec nx affected -t lint typecheck test build
pnpm dependency-checks                          # every package.json declares what its source imports
pnpm format:check                               # Oxfmt, as the `format` job runs it
pnpm exec vitest run --config vitest.unit.config.mts --coverage
pnpm exec nx run auth-server:openapi-export     # if you changed a route; commit both exports
pnpm stable-surface                             # drift, tags and breaks since the last release
pnpm exec nx run infra-db:test-integration      # if you touched schema, migrations, or repositories
pnpm exec nx run auth-server:test-integration   # if you touched wallet federation or credential status
pnpm nx run wire-suite:run                      # against a running server (apps/wire-suite/README.md)
pnpm wire-coverage                              # after a full wire run with the JSON reporter
```

If you changed anything under `apps/docs-site`, add:

```bash
pnpm exec nx run docs-site:typecheck
pnpm exec nx build docs-site
```

On Windows, expect `pnpm format:check` noise unrelated to your change — see the
[CRLF gotcha](/extend/repo-map/#local-development-gotcha-crlf-on-windows).

## See also

- [Request lifecycle](/extend/architecture/) — what the unit tier's stubs stand in for.
- [Repository map](/extend/repo-map/) — the boundary rules `nx lint` enforces.
- [Frontmatter contract](/extend/frontmatter/) — what the docs-site schema requires of a page.
