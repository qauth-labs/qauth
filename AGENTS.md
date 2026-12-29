<!-- nx configuration start-->
<!-- Leave the start & end comments to automatically receive updates. -->

# General Guidelines for working with Nx

- For navigating/exploring the workspace, invoke the `nx-workspace` skill first - it has patterns for querying projects, targets, and dependencies
- When running tasks (for example build, lint, test, e2e, etc.), always prefer running the task through `nx` (i.e. `nx run`, `nx run-many`, `nx affected`) instead of using the underlying tooling directly
- Prefix nx commands with the workspace's package manager (e.g., `pnpm nx build`, `npm exec nx test`) - avoids using globally installed CLI
- You have access to the Nx MCP server and its tools, use them to help the user
- For Nx plugin best practices, check `node_modules/@nx/<plugin>/PLUGIN.md`. Not all plugins have this file - proceed without it if unavailable.
- NEVER guess CLI flags - always check nx_docs or `--help` first when unsure

## Scaffolding & Generators

- For scaffolding tasks (creating apps, libs, project structure, setup), ALWAYS invoke the `nx-generate` skill FIRST before exploring or calling MCP tools

## When to use nx_docs

- USE for: advanced config options, unfamiliar flags, migration guides, plugin configuration, edge cases
- DON'T USE for: basic generator syntax (`nx g @nx/react:app`), standard commands, things you already know
- The `nx-generate` skill handles generator discovery internally - don't call nx_docs just to look up generator syntax

<!-- nx configuration end-->

# QAuth Project Guide

QAuth is an open-source **OAuth 2.1 / OIDC identity server** (TypeScript/Fastify).
Its **near-term identity is an authorization server for MCP servers and AI agents**
(see [ADR-007](./docs/adr/007-mcp-first-positioning.md)) — the MCP/agent-native
authorization layer (agent client type, RFC 8693 on-behalf-of delegation, scope
modes, step-up), production hardening and the environment-aware posture
([ADR-008](./docs/adr/008-environment-aware-authorization.md)) all ship today. By
design it is also a **federation hub**: upstream identity sources
(email/password and — behind a default-off flag — Verifiable Credential wallets;
external OIDC providers still to come) plug in through the `CredentialProvider`
interface, and downstream apps receive standard OAuth 2.1 access tokens and OIDC
ID tokens.

**Status.** QAuth is pre-1.0. The plan is the 0.x → 1.0 path of
[ADR-018](./docs/adr/018-1-0-scope-and-stability.md), tracked as the milestones
`v0.2` … `v1.0`; the older `MVP` and `T0`–`T6` tracks are finished. The README's
"What works today" and `apps/docs-site/src/lib/status.ts` (the source of the
docs site's status page) say what ships. State these correctly — none of them
is "deferred":

- The ADR-002 identifier-abstraction migration is **complete** (epic #224;
  migrations 0010–0012). `users` is a pure identity anchor; credential data lives
  in `user_credentials`.
- Post-quantum hybrid signing is **implemented and default-on** (epic #241,
  #1195). `HYBRID_SIGNING_ENABLED=true` and
  `SIGNING_ALGORITHM_MODE=ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` are the
  defaults; a realm on Ed25519 moves to that key set once. The crypto layer
  stays crypto-agile via `@qauth-labs/core-crypto`.
- Wallet federation **works end-to-end behind `WALLET_FEDERATION_ENABLED`**
  (default off): the OID4VP verifier, SD-JWT VC validation, key attestations,
  status-list revocation, the claims pipeline and the browser sign-in flow are
  merged, with an E2E suite covering account linking, returning login, the
  refusal to create an account at wallet sign-in (ADR-009 §1, amended
  2026-10-19) and `acr`. Validated only against a mock wallet so far. Open:
  the real-wallet interoperability pass (#376).
- **`WalletProvider.verify()` throws unconditionally and must keep throwing** —
  a deliberate fail-closed property, not a stub. Never "fix" it. Wallet login
  does **not** use it; it runs on the dedicated seam of the Interaction API's
  wallet steps + `/oid4vp/response` in `apps/auth-server`. The provider is the generic
  `CredentialProvider`-registry entry point, which no wallet path calls.

Guides, the OAuth 2.1 / OIDC reference, and the rendered design records live at
[docs.qauth.dev](https://docs.qauth.dev); the ADRs and security review that
site renders stay in `docs/adr/` and `docs/security/` in this repository.

## Architecture Principles

- **Federation First**: Upstream sources plug in via `CredentialProvider`;
  downstream apps see only standard OAuth 2.1 / OIDC tokens.
- **Modular First**: QAuth is a modular monolith; libs are designed for
  extraction into separate services later. Respect the Nx `apps/` + `libs/` boundaries.
- **API First**: Design the API (routes, schemas) before implementation.
- **Security First**: OAuth 2.1, PKCE mandatory (S256), Argon2id, timing-safe
  comparisons. Never weaken these. One PKCE exception exists, defined by
  [ADR-017](./docs/adr/017-first-party-login.md) (accepted, not yet built). On the
  experimental FiPA endpoint, PKCE is on by default, and an operator may switch
  it off per client. The redirect flow always requires PKCE.
- **Performance**: Consider it, but don't over-optimize prematurely.

## Code Standards

- **Language**: English for all code, comments, docs, commits, issues, and PRs.
  Only user-facing content may be localized (i18n).
- **TypeScript**: strict mode; prefer type safety over `any`.
- **Naming**: `camelCase` (variables/functions), `PascalCase`
  (classes/interfaces/types), `UPPER_SNAKE_CASE` (constants), `kebab-case`
  (file names).
- **Docs**: JSDoc/TSDoc for public APIs; concise comments for complex logic.
- **Versioned identifiers**: until QAuth 1.0.0, every QAuth-defined version is a
  release candidate — `v1-rc.0`, never a bare `v1` — in URNs, URIs, API paths,
  audiences, event types and format ids (`qauth-vectors/1-rc.0`). A bare `v1`
  is the 1.0 stability promise; a breaking change before 1.0 raises the rc
  number ([ADR-018 §5](./docs/adr/018-1-0-scope-and-stability.md)).
- **Specifications**: never quote or cite a specification from memory. Fetch
  the pinned text with `spec get --set qauth <key>[@rev] <section>` (search
  with `spec grep --set qauth <regex>`) and cite it as `key@rev §section`,
  e.g. `rfc9700@rfc9700 §2.1`. An automated checker keeps the pins current.

## Commits & Pull Requests

- **Conventional Commits**: `feat:`, `fix:`, `docs:`, `style:`, `refactor:`,
  `perf:`, `test:`, `chore:`. Scope where useful, e.g.
  `feat(auth): implement OAuth 2.1 authorization code flow`. Common scopes:
  `auth`, `oauth`, `db`, `config`, `ci`, `api`.
- **PRs**: small and focused; clear English description; link issues
  (`Fixes #N` / `Closes #N`); ensure CI passes before requesting review.

## Feature status

`apps/docs-site/src/lib/status.ts` is the one record of what ships. The docs
site's status page renders it, and every release carries it to qauth.dev as
`qauth-status.json`, which the site builds its feature statuses from. A pull
request that changes what a feature does keeps that record true itself:

- A new user-facing feature gets an entry, with a new stable kebab-case `id`.
  Never rename or reuse an id.
- When the pull request closes an issue that an entry lists after `Open:`,
  take the issue out of the list. If no open issue is left, the entry becomes
  `state: 'shipped'`.
- A gating flag whose default changes, or that is renamed, is updated in the
  entry's `flag`.
- Work in the 1.0 plan that is not built yet is `planned`, with its issue
  after `Open:`.

CI enforces each rule: the issue-state check, the feed's export rules
(`scripts/site-status/export.mts`) and the flag-default test. Do not open pull
requests in the marketing repository for this; its copy is written once per
release.

## Flows & Screens

- Change the graph before the code: every flow and screen is a graph in `graphs/` ([guide](./graphs/README.md)).
- Run `pnpm nx run graphs:verify` before a commit.
- Never edit a generated file, such as `graphs/domain/*.generated.yaml`; `pnpm exec delurio extract` writes those two.

## Dependencies & Testing

- Prefer well-maintained libraries; check security advisories before adding;
  document why a dependency is needed; keep them current.
- Write tests for business logic and public APIs; aim for meaningful coverage.

## Agents & Skills

This repo ships Claude Code agents (`.claude/agents/`) and skills
(`.claude/skills/`). Invoke them as the work demands:

- **Agents**: `auth-specialist` (OAuth/auth implementation & review),
  `code-reviewer` (quality/security review), `debugger` (failures & root cause),
  `pr-opener` (open PRs), `product-manager` (scope/phase/task breakdown).
- **Domain skills**: `auth-oauth`, `oauth-oidc`, `auth-engine`, `schema`,
  `security`, `api-design`, `fastify`, `errors`, `validation`.
- **Workflow skills**: `nx-commands`, `nx-testing`, `nx-ci`, `nx-database`,
  `nx-docker`, `nx-project`.
- **GitHub skills**: shared conventions in `github-conventions`, plus focused
  operations (`create-issue`, `create-pr`, `add-sub-issue`, `add-to-project`,
  `investigate-issue`, `set-milestone`).
