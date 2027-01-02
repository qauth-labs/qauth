# Contributing to QAuth

Thanks for your interest in contributing! QAuth is an open-source OAuth 2.1 /
OIDC identity server for the agent era, built as a federation hub and crypto-agile
for the post-quantum transition. This guide covers how to get set up and the
conventions the repo enforces.

By participating in this project, you are expected to uphold our
[Code of Conduct](./CODE_OF_CONDUCT.md).

## Prerequisites

- **Node.js** ≥ 26.10.0 (see `.nvmrc` — `nvm use`)
- **pnpm** ≥ 12.14.0 (`npm install --global pnpm@12.14.0`; Node 26 no longer ships corepack)
- **Docker** 23.0+ (BuildKit) and Docker Compose 2.0+ (for Postgres 18 + Redis 7)

## Getting started

```bash
pnpm install
pnpm exec lefthook install     # git hooks: once per clone, from the main checkout
cp .env.docker.example .env   # fill in the values listed in the README's Quick start
docker compose up -d          # the whole stack
curl http://localhost:3000/health
```

`http://localhost:3000` is the `realm-origin` service: it sends `/ui/` to the ceremony app, which
draws every sign-in page, and everything else to the auth server.

Interactive API docs (OpenAPI / Swagger UI) are at `/docs` on the running instance.

## Development workflow

This is an [Nx](https://nx.dev) monorepo — always run tasks through Nx rather than
the underlying tooling:

```bash
pnpm nx serve auth-server        # run an app
pnpm nx test <project>           # test one project
pnpm nx affected -t lint test typecheck   # validate only what you changed
pnpm format                      # oxfmt: format the repository in place
pnpm format:check                # oxfmt --check, as CI's format job runs it
```

The tests of the UI projects (`libs/ui`, the consoles, the ceremony app and the developer portal) run
their components in headless Chromium. Install the build the pinned Playwright drives, once and again
when Playwright moves:

```bash
pnpm exec playwright install chromium-headless-shell
```

`nx serve auth-server` runs the auth server alone. Its APIs answer, but nobody can sign in with a
browser: `/oauth/authorize` redirects to `/ui/interaction/<id>`, which the ceremony app serves and
the auth server answers with `404`. To work on a sign-in, run the stack in development mode, which
reloads the auth server and the ceremony app on each change:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

Before opening a PR, make sure the affected projects pass and the files are formatted:

```bash
pnpm nx affected -t lint test typecheck build
pnpm dependency-checks
pnpm format:check
```

`lint` runs Oxlint (`.oxlintrc.json`); `dependency-checks` checks that every package.json declares
what its project's shipped source imports, and nothing more (`scripts/dependency-checks`); Oxfmt
formats with `.oxfmtrc.json`. `typecheck` runs `tsc`, the native compiler of TypeScript 7, which is
the only TypeScript in the workspace; on the docs site it also reads the `.astro` files, through
Astro's content mapper. Point your editor at the workspace's version.

Oxlint runs the `correctness` category of its listed plugins as errors, and rules that read types, through
`oxlint-tsgolint`. A rule of the category that is off is named in `.oxlintrc.json` with its reason.
`typescript/no-floating-promises` refuses a promise nobody awaits: await it, handle its rejection, or
write `void` before it where nothing may wait for it. `typescript/unbound-method` refuses a method
taken from its object, which would lose its `this`: call it on the object, or declare it in the
interface as a function property (`readonly read: (id: string) => Row`). A name that nothing reads on
purpose starts with `_`. Only `qauth/jsx-no-literals` still warns, on the developer portal's pages,
until each moves to the message catalog.

Every project extends `tsconfig.base.json`, except the two under `libs/sdk/*/examples`, which
stand alone as a reader's own project would. A new project does not set again a strict flag that
file sets. With `noUncheckedIndexedAccess`, what an index, a record key or a regular expression's group gives may
be `undefined`: check it where it is read and say what happens when it is missing, never with `!`.
In the database library, `returnedRow` reads the row an insert always returns. In a test, `?.` is
enough where the matcher fails on `undefined`; elsewhere use `assert.isDefined` (Vitest) or
`defined` from `@qauth-labs/shared-testing/defined`. With
`noPropertyAccessFromIndexSignature`, `record.name` means that the type declares `name`; a key
that only an index signature allows, such as a request header, an environment variable or a claim,
is read as `record['name']`. With `noImplicitReturns`, a function that returns a value on one path
says what it returns on every other: end the path that has none with `return undefined`. With
`noImplicitOverride`, a member that replaces one of the base class is marked `override`. With
`noFallthroughCasesInSwitch`, a `case` that holds statements does not run on into the next one. With
`erasableSyntaxOnly`, only syntax that Node can leave out is allowed: no `enum`, no `namespace` that
holds values and no parameter property (`constructor(readonly reason: string)`); declare the field
and assign it in the constructor. With `verbatimModuleSyntax`, an import that is only a type says so
(`import type { Row }`), and every other import loads its module at run time. The code is checked as
ES modules, but the server, the CLI, the migration runner and the KEK adapters ship as CommonJS
bundles, where `import.meta` is empty. Use `__filename` there: those builds refuse `import.meta`.

Your local runs use Nx's local cache only. CI's `affected` legs also read a self-hosted
remote cache that only runs on main write to (`.github/actions/nx-remote-cache`), so a pull
request replays the tasks main already ran; a fork's pull request gets no cache token and
computes everything. A cached task is only as good as its declared `inputs`: when you add a
file a target reads, add it to that target's inputs too, or CI will replay a stale result.

## Architecture principles

Keep changes aligned with the principles in [`AGENTS.md`](./AGENTS.md):

- **Security first** — OAuth 2.1, mandatory PKCE (S256), Argon2id, timing-safe
  comparisons. Never weaken these.
- **Federation first** — upstream sources plug in via `CredentialProvider`;
  downstream apps see only standard OAuth 2.1 / OIDC tokens.
- **API first** — design routes and schemas before implementation.
- **Modular first** — respect the Nx `apps/` + `libs/` boundaries.

## Flows and screens are graphs

Every QAuth flow and screen is written as a graph in [`graphs/`](./graphs/README.md)
([ADR-021](./docs/adr/021-flows-and-ui-as-semantic-graphs.md)). The graph is the specification, and
the code implements it.

**The rule: change the graph first, then the code, in the same pull request.** A pull request that
adds or changes a flow or a screen does not merge without its graph. Run
`pnpm nx run graphs:verify` before you commit. The [guide](./graphs/README.md#writing-a-graph) has the
order of work, an example to try and the commands.

**For issue writers:** an issue that adds or changes a flow or a screen has this line, the definition
of done, among its acceptance criteria. Copy it as it is; the pull request template has it too.

```markdown
- [ ] Graph (CI): the graph of every flow or screen this change adds or alters is in graphs/ in the same pull request, and the graph checks pass.
```

## Commits

We use [Conventional Commits](https://www.conventionalcommits.org/), enforced by
commitlint via a [lefthook](https://lefthook.dev) `commit-msg` hook (`lefthook.yml`):

```
<type>(<scope>): <subject>
```

- **Types**: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `ci`
- **Common scopes**: `auth`, `oauth`, `db`, `config`, `ci`, `api`, `portal`
- Example: `feat(oauth): add RFC 8693 token exchange for agent delegation`

The `pre-commit` hook scans the staged changes for secrets with
[gitleaks](https://github.com/gitleaks/gitleaks#installing), then runs `oxlint --fix` and Oxfmt
on the staged files and stages what they rewrote. Without gitleaks on your `PATH` it prints a
warning and skips the scan, so install it: CI scans every commit of your pull request again, and
a secret found there is already public.

The hooks are installed once per clone with `pnpm exec lefthook install`, from the main
checkout, and every worktree shares them; a new worktree needs only its own `pnpm install`. In a
clone from before lefthook, where husky set `core.hooksPath`, run
`pnpm exec lefthook install --reset-hooks-path` once instead. A `pnpm install` on a branch from
before lefthook sets that path again, for every worktree of the clone: bring `main` into the
branch first, or run the same command afterwards.

## Pull requests

- Keep PRs small and focused; write a clear English description.
- Link issues with `Fixes #N` / `Closes #N`.
- Ensure `pnpm nx affected -t lint test typecheck build`, `pnpm dependency-checks` and
  `pnpm format:check` pass before requesting review.
- `main` takes a pull request only when CI's `ci-ok` check is green, and only with a merge commit.
  `ci-ok` passes when every job of `.github/workflows/ci.yml` did, and every other workflow that
  ran on the pull request's head commit. A job you add to `ci.yml` goes into its `needs`. When you
  run a failed job of another workflow again, use "Re-run failed jobs" on the CI run afterwards.
  A pull request into another branch reports `ci-ok (not into main)` instead, unless it is in a
  stack that ends at `main`. When you point a pull request at `main` yourself, also one you took
  out of a stack, push to it, or close and reopen it, to run CI against `main`.
- Your commits need no signature. Maintainers merge under the same rules. An owner of the
  organization can also merge a pull request without a green `ci-ok`, such as while CI is still
  running. That is a decision about that one pull request: a rule that no pull request can meet is
  changed, not bypassed.
- A pull request that changes prose alone skips the unit suite, the image smoke tests, the wire
  suite and the stable-surface check; the docs checks still run. What counts as prose is a list in
  `scripts/ci-gate/lib.mjs`: the Markdown at the root and in `docs/`, the docs site's pages and the
  agent instructions, without the pages a library's or an app's tests compare with its code. A
  deleted or renamed page runs everything. A test you add that reads a listed file goes into the
  `docs-checks` job, or the file into `CHECKED_WITH_CODE` there.
- A PR that adds, renames or removes an environment key registers it in the
  configuration key registry in the same PR, with its tier, role, default and
  one sentence (see [`libs/server/config`](./libs/server/config/README.md#configuration-key-registry)).
- A PR may bring no high or critical advisory, on any path, development tooling included. The
  `Dependency audit` workflow compares `pnpm audit` on the PR with the same on its base branch,
  fails on an advisory only the PR has, and lists every advisory in its job summary. An advisory
  already on `main` fails no PR: once a day the workflow audits `main` and keeps one issue of
  every advisory open there, whatever its severity. Fix an advisory with a floor in `overrides`
  in `pnpm-workspace.yaml`: a direct update can leave a second, vulnerable copy that a transitive
  dependent pins. Accept one under `audit.ignore` only when no release fixes it, with a comment
  that says why and until when.
- The same workflow checks the Rust lockfiles of `main` once a day, with `cargo audit` and
  `cargo deny`, and keeps a second issue of the advisories and yanked crates it finds. A new
  `Cargo.lock` gets a line in `scripts/dependency-audit/rust-lockfiles.txt` and a `deny.toml` beside
  it. A PR that touches the native addon is checked by `crypto-native.yml`.
- A container image in a Dockerfile, a Compose file or a workflow is written with its tag and its
  digest, `node:26-trixie-slim@sha256:…` (`docker buildx imagetools inspect <image>` prints the
  digest). Dependabot opens a pull request when a tag's digest moves; `.github/dependabot.yml` lists
  what it does not read. The test in `scripts/image-refs` fails on a `FROM` or an `image:` without a
  digest, and on a `docker/setup-buildx-action` step that does not name its BuildKit image that way
  (`driver-opts: image=moby/buildkit:v…@sha256:…`). CI's `actionlint` job fails on a workflow's
  `uses: docker://…` without a digest.
- A job of a release workflow with `id-token: write` can sign in QAuth's name, so it checks out
  nothing and builds nothing: hand it the file or the digest from the job that builds. The test in
  `scripts/release-signing` lists the actions and the commands such a job may use, and fails on any
  other.
- After you change a `uses:` in a workflow, or add a workflow, run `gh actions-lock` (once per
  machine: `gh extension install github/gh-actions-lock`) and commit `actions.lock`, beside the
  workflows, with it. The file pins every action to the commit of the release the workflow names,
  and CI's `actionlint` job fails when the two do not match. Never edit it by hand. In a review, a
  new `commit` under an unchanged `ref` is a release its publisher moved: find out why before you
  accept it.
- CI's `gitleaks` job (`scripts/secret-scan.sh`) fails on a secret in any commit the PR adds, a
  merge commit and a test key included, so generate test keys at run time. Removing the secret in a
  later commit does not turn the job green: revoke it if it is real, rewrite the commit that added
  it and force-push. For a false positive, or a published test vector, put a `gitleaks:allow`
  comment on the line in the commit that adds it, or list it in `.gitleaksignore` as
  `<file>:<rule>:<line>` (without the commit, whose hash changes with every push), and say why in
  the PR.
- All code, comments, docs, commits, and PRs are in **English**; only user-facing
  content may be localized.
- The pull request template lists four checks. Tick each one that applies: a stable route
  added or changed, with its wire test (below); an event type added, and registered
  ([`libs/shared/events`](./libs/shared/events/README.md#adding-an-event-type)); a migration
  added, and non-destructive (it drops or renames no table or column, narrows no column type
  and deletes no rows, [ADR-018 §5](./docs/adr/018-1-0-scope-and-stability.md)); a flow or a screen
  added or changed, with its graph. CI fails when an API operation or a page has no entry in
  `graphs/claims.yaml`, or a command or a background job none in `graphs/commands-and-jobs.yaml`,
  and when code a graph cites changed and the graph did not. Where the graph is
  still right, the description says why: `Graph: unchanged — <reason>`
  ([`graphs`](./graphs/README.md#claims)).

## How the wire suite grows

QAuth's 1.0 promise is what a client sees over HTTP
([ADR-018 §5](./docs/adr/018-1-0-scope-and-stability.md)). The wire suite,
[`apps/wire-suite`](./apps/wire-suite/README.md), guards it: black-box tests that talk to a running
server and nothing else. CI builds the server image from each pull request and runs the suite
against it.

**For issue writers:** "conformance suite" means this suite. A conformance test is a test in
`apps/wire-suite`. Name the OpenID Foundation's certification suite in full when you mean that one.

The rules:

- **A new or changed stable route needs a wire test in the same pull request.** A stable route is
  an operation of the OpenAPI document (`apps/docs-site/public/openapi.json`) whose
  `x-qauth-stability` is `stable`. Mark the test with the operation in a `describe` or `it` title,
  written exactly as the document lists it: `[POST /oauth/token]`,
  `[GET /developer/v1-rc.1/clients/{clientId}]`. A tag on a `describe` covers every test inside
  it, and a title may carry several tags. Tag a test only for the operation it checks, not for one
  it passes through on the way.
- **Wire tests cite the spec.** A title names the spec and the section it checks, in the form the
  [conformance matrix](./docs/conformance/README.md) reads: `RFC 7009 §2.2`, `OIDC Core 1.0 §5.3`.
- **The suite imports no server code.** It uses `fetch`, `jose` and its own helpers. `nx lint`
  refuses an import of any workspace project into the suite.

CI holds the first rule. `scripts/wire-coverage.mjs` reads the OpenAPI document and the wire
suite's report, and fails when a stable operation has no passing test that tags it. An
experimental operation is exempt: a default deployment does not serve it. The Authority Tree's own
routes (`/agent/`, `/agent-sessions`, `/agent-tokens`) are experimental and need a tagged test all
the same, in `suites/authority-tree/`, or the suite's unit tests fail. The stable operations
that have no wire test yet are listed in `apps/wire-suite/exempt-operations.json`, each with a
reason and an issue. **That list may only shrink.** CI fails a pull request that adds an entry,
and the pull request that gives an operation its wire test removes the operation's entry. After a
local run of the suite, `pnpm wire-coverage` runs the same check.

## Releases

Releases are cut by maintainers. One tag, `vX.Y.Z` or `vX.Y.Z-rc.N`, releases
every container image, the `qauth` command and every SDK package at QAuth's
version.
[RELEASING.md](./RELEASING.md) has the steps, the version rule and how to roll
back. Every pull request also packs
each SDK as npm would receive it and installs it into an empty project, so a
change that would break a published package fails there first.

## Reporting security issues

Do **not** open a public issue for security vulnerabilities. Use GitHub's private
[security advisory](https://github.com/qauth-labs/qauth/security/advisories/new)
flow instead.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](./LICENSE).
