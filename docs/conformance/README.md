# Spec-conformance matrix

QAuth's requirements are written by the IETF and the OIDF, not by us. This
directory holds the join between those normative requirements and the tests
that prove them, so that **"which normative requirements do we satisfy, and
which do we knowingly not"** is answerable without reading the whole suite.

It doubles as the evidence package for OpenID Foundation OP certification,
which [the certification runbook](../oidf-op-certification-runbook.md) already
anticipates.

## What is here

| Path                          | What it is                                                                                                  |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `specs.json`                  | The alias registry — which strings in a test title mean which spec, and the ratchet                         |
| `requirements/<id>.json`      | The requirement rows, hand-authored and reviewed like code                                                  |
| `scripts/spec-matrix.mjs`     | The joiner and the CI gate (repo root, not an Nx project)                                                   |
| `scripts/spec-matrix.test.ts` | The joiner's own guard — chiefly that a missing, empty or shape-changed report can never render as "proven" |

The joiner writes `dist/conformance/matrix.md` and `dist/conformance/matrix.json`.
Both are gitignored on purpose: the reviewable content is the hand-authored JSON,
which is diffed in every PR, whereas a checked-in render would churn on every
added test. CI uploads the rendered matrix as a build artifact and posts it as a
job summary, so every PR shows the delta without downloading anything.

## Running it

The gate joins three reports: the in-repo unit suite's, and two of the
[wire suite](../../apps/wire-suite/README.md), which tests the built server over
HTTP: one of a server with its switches at their defaults, and one of a server
with the Authority Tree on. Each runs once, with two reporters; the JSON report is
what the gate reads.

```bash
pnpm exec vitest run --config vitest.unit.config.mts --coverage --reporter=default \
  --reporter=json --outputFile.json=dist/vitest-report.json

# Against a running server — see apps/wire-suite/README.md for the setup.
pnpm exec nx run wire-suite:run -- --reporter=default \
  --reporter=json --outputFile.json="$PWD/dist/wire-report.json"

# Against a server with the Authority Tree on (the same README).
pnpm exec nx run wire-suite:run -- --project authority-tree --reporter=default \
  --reporter=json --outputFile.json="$PWD/dist/wire-authority-tree-report.json"

pnpm spec-matrix    # node scripts/spec-matrix.mjs with a --vitest-report for each of the three, --out-dir dist/conformance, then pnpm wire-coverage
```

`--vitest-report` may be given any number of times. A test in any of the reports
counts as evidence, so a wire test whose title cites a registered section proves
that row exactly as a unit test does.

Exit codes: `0` clean, `1` gate failure, `2` input error. A missing, empty or
shape-changed report is an **input error**, never a clean matrix — certification
evidence that fails open is worse than no evidence at all. Each report is checked
on its own: a broken wire report exits `2` even when the unit report is fine, so
the matrix can never pass on one suite while another silently dropped out.

## Operations: the wire coverage gate

A test earns its way into the matrix by citing the spec; an operation of the API
earns its wire test the same way. `scripts/wire-coverage.mjs` (#535) reads the
committed OpenAPI document, `apps/docs-site/public/openapi.json`, and the wire
suite's report, and fails when a stable operation has no passing wire test whose
`describe` or `it` title carries it as `[METHOD /path]` — `[POST /oauth/token]`,
`[GET /a/{id}]`. An `experimental` operation is exempt, and so is a stable one
that `apps/wire-suite/exempt-operations.json` lists with a reason and an issue.
That list may only shrink.

`pnpm spec-matrix` runs it after the joiner, so CI's `conformance-matrix` job
checks both; `pnpm wire-coverage` runs it alone. Its exit codes match the
joiner's, and a missing, empty or shape-changed wire report is an input error
here too. The rules for contributors are in the "How the wire suite grows"
section of [CONTRIBUTING.md](../../CONTRIBUTING.md#how-the-wire-suite-grows) and
in the [wire suite's README](../../apps/wire-suite/README.md).

## The alias registry

`specs.json` maps every spelling a test title uses onto one spec id, so the
citation grammar can drift without touching a single requirement row: `OIDC Core`,
`OIDC Core 1.0` and `OpenID Connect Core 1.0` all resolve to `oidc-core-1_0`.

Each spec carries a `sealed` flag, and that is the ratchet:

- **`sealed: false`** — rows are still being written. A citation that matches no
  row is reported in the matrix's "Citations with no row" section and is the
  backlog.
- **`sealed: true`** — the row list is complete for every section the suite
  cites. A citation that matches no row is a **build failure**, so new citations
  cannot quietly outrun the requirement list.

## The requirement rows

Each row in `requirements/<specId>.json` carries:

- **`section`** — dotted, no `§`. This is the join key.
- **`level`** — the RFC 2119 keyword: `MUST`, `SHOULD`, `REQUIRED`, `OPTIONAL`, …
- **`quote`** — a short **verbatim** quote of the normative sentence, so a
  reviewer never has to trust our paraphrase.
- **`applies`** — optional; which QAuth surface the requirement lands on.
- **`status`** — one of four, below.
- **`evidenceMatch`** — optional, `covered` rows only; see below.

### `evidenceMatch`, and why a section is not a requirement

The join key is `(specId, section)`, and a spec section is routinely far coarser
than a single requirement. OIDC Core §2 declares the **whole** ID Token claim
set; RFC 8414 §2 declares the **whole** metadata document. Section matching
alone would therefore let every test citing §2 stand as proof of every §2 row —
which is how a certification artifact ends up naming an `acr`-value test as its
evidence that the ID Token carries a correct `iss`, and how deleting the test
that actually proves `iss` leaves the gate green.

`evidenceMatch` is the narrowing. It is a regular-expression source string; a
citing test counts as evidence for that row only if its `fullName` **also**
matches it, case-insensitively. It can only ever remove evidence, never add it,
so a row carrying one is strictly harder to prove than a row without one, and a
pattern that fails to compile matches nothing at all.

Write one on every row that shares a section with a row about something else.
When the gate reports such a row as unproven it names the pattern, so the fix —
cite the test that really proves the sentence, or correct the pattern — is
obvious from the annotation alone.

A row may hold in several places, such as two endpoints or two kinds of client, or
list several conditions in one sentence. Give it a **list** of patterns then. Each
pattern needs a passing test that matches it, and the matrix names one test for
each, or says which pattern has none. With one pattern `a|b` either test is enough,
so the row would stay proven after the test of one of the places is gone. Write
`a|b` inside a pattern only for two tests of the same place, such as a unit test
and a wire test.

A list that one `MUST` governs is one row, which quotes all of it: an item alone
has no keyword that a reader could check the row's `level` against.

### The four statuses

The distinctions carry the whole value of the document.

- **`covered`** — must be proven by at least one **passing** citing test.
  Unproven fails the build. A row whose only citing tests are skipped counts as
  unproven, because a skipped test proves nothing.
- **`manual`** — settled outside the unit suite: deployment configuration, or
  the external OIDF conformance run. Requires an `evidenceRef` path, optionally
  with a `#anchor`, which the joiner asserts resolves. This is where "there has
  been no external certification run yet" lives — the runbook is the evidence,
  and the row says so.
- **`waived`** — in profile, knowingly not satisfied. Requires `reason`,
  `decision` (an issue reference or a resolvable path) and `revisit` (an ISO
  date or `never`). Never fails the build; renders in its own prominent section.
- **`n/a`** — outside QAuth's profile: the implicit and hybrid flows,
  client-side obligations. Requires `reason`. Never fails the build.

**Do not collapse `waived` into `n/a`.** `n/a` means the requirement never
applied to QAuth. `waived` means it applied and we chose not to satisfy it. For
a certification reviewer, conflating the two destroys the document.

## How the join works

The joiner reads the Vitest JSON reports the coverage step and the wire-suite
job already emit — no suite is run twice — and extracts `(specId, section)`
citations from each test's `fullName`. Matching `fullName` rather than the leaf
title is what makes a `describe`-level citation carry down to every test inside
it.

Sections match **hierarchically**: a test citing `§2.4` proves a row declared at
`§2.4` or at `§2`, but not one at `§2.4.1`. Cited depth in this repo ranges from
`§2` to `§4.2.1.3`, so nothing flatter works.

A bare `§X.Y` is attributed to the nearest spec name to its left in the same
`fullName`, which is how `describe('… (OID4VCI Appendix D)') > it('the §5.9.3 prohibition')`
keeps the section on OID4VCI. Unregistered spec names still act as anchors
precisely so they can block that mis-attribution; their citations are then
dropped, because only registered specs participate.

A wire test's operation tag (`[POST /oauth/userinfo]`, above) is blanked out
before any of this. Its path holds words such as `oauth` and `openid` that are
anchors, and a tag between a spec name and a bare `§` would otherwise take the
section away from the spec the title cites.

The same mechanism is why the two wallet specs are registered under
**version-qualified aliases only** — `OID4VP 1.0`, `HAIP 1.0` and their long
forms — while the bare `OID4VP` and `HAIP` tokens stay unregistered anchors in
the joiner. The suite carried some hundred bare `OID4VP §…` / `HAIP §…`
citations (signed JAR, `direct_post.jwt`, key attestations) before any row for
those specs existed, and three of them cite `HAIP §5.1` for mandates the
same-device rows are not about. Keeping the bare token foreign means an old
citation can neither falsely prove a new row at a shared section nor swell the
orphan list; a test earns its way into the matrix by spelling the version out.

The section match is what **answers** a citation — it is why a citation counts
as belonging to this spec rather than showing up under "Citations with no row".
A row's `evidenceMatch` then decides whether that row may lean on it. The two
are kept separate on purpose: narrowing one row must never turn a sibling row's
perfectly good test into an orphan.

## Explicitly out of scope

**The uncited tests are not touched, and nobody should start a backfill.** Only
a small minority of the suite cites a registered spec section in a `describe` or
`it` title, and that ratio is fine.

The exact counts are deliberately **not** written down here. A figure copied
into prose is stale the day after it is copied, and this document exists to be
trusted. Every run of the gate derives them instead and prints them twice: on
stdout (`… N assertions read from …, M of them citing a registered spec across
K file(s)`) and in the header of `dist/conformance/matrix.md`, which CI uploads
and posts as the job summary. If you want the number, run the joiner.

Most uncited tests prove internal behaviour — a helper's edge cases, an error
shape, a repository call — rather than normative text, and annotating them would
be noise that buries the citations that do mean something.

The matrix is **requirement-driven**: rows pull tests, tests never push rows. A
citation is added to a test title when a requirement row needs that test as its
evidence, and for no other reason.

Specs cited in test titles but absent from `specs.json` — ADR references,
OID4VCI, SD-JWT and the rest — are dropped at the join: they anchor a section so
it cannot be mis-attributed, and then contribute nothing. Registering one is a
deliberate act that comes with writing its rows. OID4VP 1.0 and HAIP 1.0 crossed
that line in increment 3, and only under their version-qualified spellings (see
[How the join works](#how-the-join-works)).

## Scope of increment 1

Populated: **RFC 9207**, **RFC 8414**, **OpenID Connect Discovery 1.0**, and the
**Basic-OP subset** of **OpenID Connect Core 1.0** (the ID Token, the
authorization endpoint, the token response, UserInfo, and the request-object
obligations the runbook flags). The first three are sealed; OIDC Core is not,
because its row list is deliberately partial.

Stubbed — registered so citations resolve to a stable id, rows to follow:
**RFC 6749**, **RFC 7636**, **RFC 6750**, **RFC 7591**.

Seed rows came from the runbook's Step 7 residual-item checklist and its
Basic-plan Appendix, and from the prose "Known gaps" register that used to sit in
the header comment of `apps/auth-server/src/app/routes/oauth/oidc-conformance.test.ts`.
That comment is now a pointer here, so the gap register has one home.

One of the runbook's nine Step 7 checkboxes has **no** row yet: **both
client-auth methods demonstrated** is an RFC 6749 requirement, and RFC 6749 was
one of the four stubs above. It arrives with RFC 6749's remaining rows. The
other one that waited on RFC 6749, **authorization-code reuse**, is a row since
increment 4. Every other Step 7 checkbox is a row here.

## Scope of increment 3 — the same-device return leg (#405)

Populated, both unsealed and both deliberately partial: **OpenID for Verifiable
Presentations 1.0** — the §8.2 response body (200 + JSON object, the
`redirect_uri` member and its Response Code), §14.2 and §14.3 — and the
**same-device bullets of HAIP 1.0 §5.1** plus its pointer to OID4VP §14.3. The
rows are the join for [ADR-013](../adr/013-same-device-return-leg.md): the
Response Code is minted at the `direct_post` Response Endpoint and returned
only for a flow the user started as same-device; the browser-side poll never
completes such a flow; the return leg spends the code and binds it to the
browser that started the flow.

Three things about these rows are worth knowing before adding to them:

- **The precondition is in the quote where the text allows it.** HAIP's
  mandates are bullets under "If "same-device" flow is used, then:" and the
  matrix has no conditional status, so the first bullet's row quotes the
  precondition contiguously, the later bullets' rows carry it in `applies`, and
  every conditional row's `applies` begins "Conditional —" and names the
  trigger (a flow started with `device=this`). §14.2's two MUSTs apply whenever
  a `redirect_uri` is returned — the issue's "unconditional" reading is
  narrowed to that, because §14.2 itself says the technique is not applicable
  cross-device.
- **HAIP's RECOMMENDED same-device-only is waived, not n/a.** The cross-device
  QR sign-in flow stays on both profiles; the waiver names ADR-013 and a revisit
  date. Account linking follows the recommendation: it is same-device only
  since ADR-013's 2026-11-07 amendment, so the waiver covers sign-in alone.
  "Wallets MUST follow the redirect" and §14.3.1 are Wallet obligations and are
  n/a.
- **Two rows are proven by tests that predate the registry.** The §14.2
  RECOMMENDED on strengthening `direct_post` without a redirect and §14.3.2's
  state check were unit-tested before #405; those tests were re-titled to cite
  the section with the version-qualified alias (and pinned by `evidenceMatch`)
  rather than marking the rows `covered` on a title that cites nothing — the
  same rule the rfc9700 note records: never mark a row covered to make the
  gate pass.

The request-side §8.2 rules (no `redirect_uri` parameter beside `response_uri`)
and every other section the suite already cites for these two specs are the
visible backlog under "Citations with no row" — only for titles that spell the
version out; the bare-token citations stay foreign.

## Scope of increment 4 — authorization-code replay (#627)

Registered: **OAuth 2.1**, as `oauth-2_1`, under its draft revision only —
`OAuth 2.1 draft-17` and `draft-ietf-oauth-v2-1-17` (re-pinned from `-16` on 2026-10-31). Section numbers move between
drafts, so a citation names the revision it was checked against, the same rule
that keeps `OID4VP 1.0` version-qualified. The bare `OAuth` token stays a foreign
anchor: the suite's older `OAuth 2.1 §…` citations neither prove nor orphan
against these rows. Re-pinning to a later draft is a pass over these rows and
the titles that cite them ([the spec pin log](../spec-pin-log.md)).

Populated, unsealed: OAuth 2.1 §4.1.3 (a code yields an access token once; a
second valid redemption is denied and revokes what the first issued) and §7.5.3
(a replay with invalid parameters revokes nothing), the first RFC 6749 row
(§4.1.2, the same obligation in its original form), and RFC 9700 §4.2.4, which
restates it. The RFC 9700 row replaces a waiver that was filed under §4.5 with
RFC 6749's sentence as its quote; the text RFC 9700 actually has is in §4.2.4.

All five rows are proven by the token endpoint's unit tests: one `describe`
title cites OAuth 2.1 §4.1.3, RFC 6749 §4.1.2 and RFC 9700 §4.2.4, and the tests
inside it that prove §7.5.3 cite it in their own titles. The container-backed suite
(`apps/auth-server/src/app/code-replay.integration.test.ts`) proves the same
behaviour end to end, but integration suites are not in the reports the gate
reads.

## The authorization endpoint's no-CORS row (#930)

One OAuth 2.1 row joined increment 4's: §3.1 says CORS MUST NOT be supported
at the authorization endpoint, a rule that has stood since `-09` and that `-17`
reworded. QAuth leaves every `browser` route
out of CORS, so the row's `applies` names them all. The assembled app's
route-surface suite (`apps/auth-server/src/app/route-surfaces.test.ts`) proves
it: with `CORS_ORIGIN` set, a preflight for `/oauth/authorize` gets no answer
and neither `GET` nor `POST` sends `Access-Control-Allow-Origin`, under a
`describe` title that cites `OAuth 2.1 draft-17 §3.1`. The token endpoint's
CORS (§3.2, §9.3.4) binds "authorization servers that support browser-based
applications", which an operator chooses by listing their origins in
`CORS_ORIGIN`, so it has no row.

## Scope of increment 8 — client authentication at revocation and introspection (#626)

Registered, all unsealed: **RFC 7009**, **RFC 7662** and **RFC 7523**. The
revocation and introspection endpoints now authenticate a client as the token
endpoint does, a `private_key_jwt` assertion included, so the rows cover what
those two endpoints owe and the assertion checks they share with it.

- RFC 7009: a client revokes its own refresh tokens (§2), and the
  `token_type_hint` never narrows the search (§2.1).
- RFC 7662: the endpoint takes a caller only once it has authenticated (§2.1),
  and a token the caller may not see is reported inactive (§2.2).
- RFC 7523: `sub` is the client's `client_id`, `aud` is the server's own
  identity, an expired assertion is refused, a used `jti` is refused, the
  signature is verified (§3), and a refusal is `invalid_client` (§3.2). QAuth's
  audience rule is stricter than §3's: the issuer is the only value, and the
  token endpoint URL that §3 allows is refused (RFC 10070, ADR-017).

RFC 8414 gained two §2 rows: once `private_key_jwt` is listed for the revocation
or the introspection endpoint, that endpoint's signing-algorithm member must be
published.

The rows are proven by the unit tests of the two routes and of the assertion
verifier, and by the wire suite. The container-backed suite
(`apps/auth-server/src/app/private-key-jwt-revoke-introspect.integration.test.ts`)
proves the same behaviour end to end, but integration suites are not in the
reports the gate reads.

## Scope of increment 9 — the device authorization grant (#659, #660)

Registered, unsealed: **RFC 8628**. The rows cover the device's side of the
grant: what the device authorization endpoint does with the parameters it is
sent (§3.1), the members of its response (§3.2), the polling interval a
`slow_down` lengthens (§3.5), the discovery member (§4) and the device code's
entropy (§5.2). The person's side came with #660: the code entry at
`{issuer}/device` (§3.3), the user code shown for comparison after
`verification_uri_complete` (§3.3.1), the hard stops on user code entry (§5.1)
and the confirmation and device details of the remote-phishing controls
(§5.4).

The rows are proven by the unit tests of the device authorization store, of
the code entry and of discovery, and by the wire suite. The container-backed suite
(`apps/auth-server/src/app/device-grant.integration.test.ts`) proves the grant
end to end, a replayed device code and the code entry's controls included, but integration suites are not in
the reports the gate reads.

## Scope of increment 10 — the authorization challenge endpoint (#666)

Registered, unsealed: **OAuth 2.0 for First-Party Applications**, as
`oauth-first-party-apps`, under its draft revision only — `FiPA draft-04` and
`draft-ietf-oauth-first-party-apps-04`, the revision
[ADR-017](../adr/017-first-party-login.md) builds on. As with OAuth 2.1, section
numbers move between drafts, so the bare `FiPA` token is a foreign anchor in
the joiner: a `FiPA §…` that names no revision neither proves a row nor is read
as a section of a spec named before it.

The rows cover what the endpoint owes: client authentication on every request
(§4.1), the first-party gate (§5), `response_type` and a matching `client_id`
(§5.1), the error answers and their 403s (§5.2, §5.2.2.1), no `request_uri` in
`redirect_to_web` (§5.2.2.1.1), the `auth_session` handle (§5.3.1), the
discovery member (§8) and the per-transaction budgets (§9.3). Until #716 two
rows were waived: tokens were not sender-constrained (§9.5) and the
`auth_session` was not bound to a DPoP key (§9.6.1). Increment 11 covers both.

§8 defines `authorization_challenge_endpoint` without a keyword; its row carries
§4.1's SHOULD, which points to §8 for the member, and is proven by the
discovery test that cites §8. The rows are proven by the unit tests of the
route, the round, the request check, the `auth_session` store, the client
assertion and discovery. The container-backed suite
(`apps/auth-server/src/app/authorize-challenge.integration.test.ts`) proves
the same behaviour end to end, but integration suites are not in the reports
the gate reads.

## Scope of increment 11 — DPoP at the authorization challenge endpoint (#716)

Registered, unsealed: **RFC 9449**. The rows cover what the authorization
challenge endpoint, and the token endpoint for its codes, owe a proof: the
checks of the one shared verifier (§4.3), `token_type: DPoP` (§5), the server's
nonces (§8) and that no proof goes around them (§11.3).

The FiPA draft's rows on DPoP are proven with them: the tokens are
sender-constrained by default (§9.5), and the code and the `auth_session` are
bound to the key round 0 proved (§9.5.1, §9.6.1). One row stays waived, with
ADR-017 as the decision: §9.5 again, for a `native_backend` client whose
operator switched DPoP off, and for every one while `DPOP_ENABLED` is off. Its
`revisit` is `never`, since the operator may always choose it; each boot names
the clients it is true of.

The rows are proven by the unit tests of the verifier, its nonces, the error
handler, the two routes and the `auth_session` store. The container-backed
suites prove the same end to end, but integration suites are not in the reports
the gate reads.

## Scope of increment 12 — token exchange and authorization details (#1753)

Registered, both unsealed: **RFC 8693** and **RFC 9396**. Each has a row for
every BCP 14 requirement on an authorization server, and RFC 8693 one for a rule
that QAuth meets as the taker of a token: §4.1's, for the consumer of an `act`
claim. What a client owes is `n/a`, and has a row where QAuth's own behaviour is
worth knowing.

Some rules of the two use no BCP 14 keyword, and so have no row: RFC 8693's form
of the `act` claim (§4.1) and its `may_act` (§4.4), and RFC 9396's token request
(§6), comparison (§6.1) and discovery member (§10). The tests that cite RFC 9396
§6, and those that cite RFC 8693 §2 as a whole, show up under "Citations with no
row". Nor is there a row for what is QAuth's own or a draft's: `spawn_assertion`,
`qauth_delegation` and what the `agent-task` type asks of its fields.

What the rows say QAuth does not do:

- An `actor_token` is taken as an access token of the same realm and in no other
  form, and it never names the actor. The actor is the client that authenticated.
  So its person, its audience and its key are not checked.
- While the Authority Tree is off, the scopes an agent is registered for do not
  bound what an exchange gives it. The subject token's scope does.
- A pair of agent types that the operator does not allow is `actor_unauthorized`,
  where RFC 8693 has `invalid_request` for every refusal of a token by policy.
- `resource` and `audience` may each be repeated up to ten times.
- An earlier actor of an `act` chain can refuse a token: an administrator
  anywhere in it, and a chain of more than four. It never admits one.
- There is no pushed authorization request and no request object.
- The token endpoint reads `authorization_details` on a token exchange alone. On
  the code and the refresh token grant, and on an exchange for an ID-JAG or with a
  `spawn_assertion`, it refuses the parameter with `invalid_request`. The endpoints
  and grants that serve no agent type ignore it.
- `authorization_details` are not filtered to the audience of a token.

RFC 9396's rows hold while `AUTHORITY_TREE_ENABLED` is on. They know one type,
`https://schemas.qauth.dev/agent-task/v1-rc.0`, and the comparison that QAuth
defines for it ([ADR-014](../adr/014-agent-authority-tree.md) §5), since §6.1
leaves that to each type.

Six older rows hold for the Authority Tree too, and each now asks for a passing
test of the tree beside the ones it had: `rfc7009-2-refresh-token-revocation`,
`rfc7662-2_2-inactive-when-not-allowed`, `rfc9449-4_3-checks`,
`rfc9449-5-token-type`, `rfc9449-8-nonce-mismatch` and
`rfc9449-11_3-no-downgrade`. A new row beside the last one says where an agent
type's proof needs no nonce: wherever it comes with an access token.

The rows are proven by unit tests and by the wire suite's run against a server
with the Authority Tree on. `scripts/spec-matrix.test.ts` holds the sections that
the rows of the five RFCs name to the sections those RFCs have.
