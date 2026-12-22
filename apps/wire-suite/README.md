# wire-suite

Black-box tests that talk to a **running** QAuth over HTTP and nothing else. They guard the
wire-level stability promise of [ADR-018 §5](../../docs/adr/018-1-0-scope-and-stability.md): what
a client sees on the wire, whatever the server is written in.

CI builds the auth-server image from the pull request, starts it with Postgres and Redis, and
runs this suite against it (the `wire-suite` CI job). Its JSON report
joins the unit suite's in the [conformance matrix](../../docs/conformance/README.md), so a wire
test that cites a registered spec section counts as evidence for that row.

## Rules

- **No server code.** The suite may use `fetch`, `jose` and its own helpers, and no workspace
  project. `nx lint` enforces it in both directions: `scope:wire-suite` may depend on no project,
  and no project may depend on it (`.oxlintrc.json`). A helper shared with the server could
  carry the same encoding bug on both sides and hide it.
- **Configured only through the environment** (below). The suite refuses to start without
  `QAUTH_WIRE_ALLOW_WRITES=1`, because it registers users and uses clients on the server it
  targets.
- **Users come from `src/fixtures/users.ts` only.** Today that file calls `POST /auth/register`;
  ADR-017 replaces registration with hosted sign-up, and then this one file changes. An account a
  test signs in with comes from `createSignInAccount()`, which verifies the address through the
  mail sink when `QAUTH_WIRE_MAIL_URL` is set (below).
- **Clients come from `seed/clients.json` only.** The run provisions them with the operator seed
  command before the suite starts. The one exception is `suites/registration/`, which tests
  dynamic registration itself: it registers clients, and uses one only to show that the secret it
  was issued authenticates. No other suite uses a client the server's routes created.
- **Every stable operation has a wire test, and the test's title says which (#535).** A
  `describe` or `it` title carries each operation the test checks, written exactly as
  `apps/docs-site/public/openapi.json` lists it: `[POST /oauth/token]`, `[GET /a/{id}]`. A tag on a
  `describe` covers every test inside it, and a title may carry several. Tag only what the test
  checks: a fixture that registers an account does not test registration, and the error-format
  suite tags nothing, so each operation has its own home. `scripts/wire-coverage.mjs` reads the
  document and this suite's JSON report, and fails when a stable operation has no passing test
  that tags it, or a tag names no operation. CI runs it after the suite, in the
  `conformance-matrix` job (`pnpm spec-matrix` runs it last); after a local run with the JSON
  reporter (below), `pnpm wire-coverage` does the same. An `experimental` operation is exempt: a
  default deployment does not serve it, which `suites/experimental/` checks.
- **`exempt-operations.json` may only shrink.** It lists the stable operations that have no wire
  test yet, each with the `operation`, a `reason` and the `issue` that ends the exemption.
  `nx run wire-suite:exempt-operations` compares it with the base branch (`NX_BASE`, or `main`)
  and fails on an added entry; `lint` depends on it, so CI's affected lint leg runs it whenever the
  list changes. An entry whose operation has a passing wire test, has left the document or is
  experimental fails the coverage check, so the pull request that adds the test removes the entry.
- **A wire test calls an operation through `call('METHOD /path', …)`** (or builds its URL with
  `operationUrl`), naming it exactly as the document lists it. `src/operation-coverage.test.ts`, a
  unit test that needs no server, fails when an `/oauth/*` or `/.well-known/*` operation of the
  document has no such call in any `*.wire.test.ts`, unless it is experimental and
  `suites/experimental/` checks it: the early warning before the run.
- **A browser is a cookie jar and the redirects it follows.** The authorization endpoint sends it to
  a ceremony page (`/ui/interaction/<id>`), which the auth server does not serve. So
  `helpers/browser.ts` does what that page does: it reads each step from the Interaction API, answers
  it from the server's origin (`helpers/interaction.ts`), and stops at the client's redirect URI,
  which it never requests. The suite needs no ceremony app. `fixtures/authorization.ts` builds the seeded
  client's authorization requests (PKCE, `state`, `nonce`) and token requests.
- **What a default deployment hides comes from `src/fixtures/experimental.ts` only.** The auth
  server's tests generate it from the maximal OpenAPI export and the experimental-feature registry
  (`pnpm nx test auth-server -- -u`): every experimental operation, and every discovery member an
  experimental item adds. `suites/experimental/` checks the server answers each operation as a route
  that does not exist and lists none of the members, which holds while every switch is at its
  default, as CI starts the server.
- **Layout:** `src/suites/<area>/<topic>.wire.test.ts`.
- **Titles cite the spec and section** in the form the matrix reads, e.g.
  `describe('RFC 8414 §3 — …')` with `it('… (§3.1, §3.2)')`, or `OIDC Core 1.0 §3.1.2.1`. A bare
  `§` belongs to the nearest spec name to its left, and the joiner treats words such as `OAuth`,
  `OpenID` and `OIDC` as spec names too — so keep them, and paths like
  `/.well-known/openid-configuration`, out of a title between the spec name and its sections.
  An operation tag is the exception: the joiner blanks `[METHOD /path]` out before it reads
  citations. Put the tag first, `describe('[POST /oauth/revoke] RFC 7009 §2 — …')`.
- **`src/suites/rate-limit/**` runs last**, in its own Vitest project (`wire-budget`,
  `sequence.groupOrder` in `vitest.wire.config.mts`). It spends the registration budget of the
  address the suite connects from, which would refuse every registration after it.

## Configuration

| Variable                     | Required | Meaning                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `QAUTH_WIRE_ALLOW_WRITES`    | yes      | Must be exactly `1`. Confirms the server may be written to.                                                                                                                                                                                                                                                                                                         |
| `QAUTH_BASE_URL`             | yes      | The server's issuer identifier, e.g. `http://localhost:3000`. Discovery must report it as is.                                                                                                                                                                                                                                                                       |
| `QAUTH_ADMIN_URL`            | no       | Where admin operations go. Defaults to `QAUTH_BASE_URL`.                                                                                                                                                                                                                                                                                                            |
| `QAUTH_WIRE_CLIENT_ID`       | yes      | The confidential client from `seed/clients.json`: `wire-confidential`.                                                                                                                                                                                                                                                                                              |
| `QAUTH_WIRE_CLIENT_SECRET`   | yes      | Its secret, as the seed command printed it.                                                                                                                                                                                                                                                                                                                         |
| `QAUTH_WIRE_SSF_TRANSMITTER` | no       | `1` when the target's realm runs the SSF transmitter; the metadata suite then checks the document, and that its `jwks_uri` holds the SET keys apart from the realm JWKS, instead of the `404` problem, and the error suite checks that `/ssf/stream` refuses a request without a receiver token with a `401` problem and a Bearer challenge.                        |
| `QAUTH_WIRE_MAIL_URL`        | no       | The HTTP API of the Mailpit instance the target sends its mail to, e.g. `http://localhost:8025`. Every account the suite signs in is then verified first, as a person verifies it. Leave it unset only for a target that signs in unverified accounts (`REQUIRE_VERIFIED_ACCOUNT=false`): on a target with the default, every test that signs in fails and says so. |

## Run it locally

You need Docker and a workspace install (`pnpm install`).

1. **Configure the stack.** Copy `.env.docker.example` to `.env` and fill in `KEK` and
   `DB_PASSWORD`, as the [Docker guide](https://docs.qauth.dev/operate/docker/) describes. Leave
   the signing keys unset: the first boot generates the realm's key set, as CI's run does. Then
   raise the rate limits
   for the run, as CI does — every request of the suite comes from one address, and the defaults
   allow three registrations and five logins per window:

   ```bash
   RATE_LIMIT_MAX=10000
   REGISTRATION_RATE_LIMIT=100
   LOGIN_RATE_LIMIT=100
   INTROSPECT_RATE_LIMIT=1000
   VERIFICATION_RATE_LIMIT=100
   # Optional: lets you run the suite again a minute later (see below).
   REGISTRATION_RATE_WINDOW=60
   ```

   The suite makes its accounts through `POST /auth/register`, which a realm's sign-up switch
   closes (`ALLOW_SIGN_UP`, off by default), and signs them in through the Interaction API, and the
   server signs in only verified accounts by default. Through Compose, open sign-up, let
   unverified accounts sign in and leave `QAUTH_WIRE_MAIL_URL` unset:

   ```bash
   ALLOW_SIGN_UP=true
   REQUIRE_VERIFIED_ACCOUNT=false
   ```

   Compose forwards only the settings it lists, and `TOKEN_RATE_LIMIT`, `AUTHORIZE_RATE_LIMIT`,
   `USERINFO_RATE_LIMIT`, `REGISTER_CLIENT_RATE_LIMIT` and `SMTP_*` are not among them. A full
   run sends the token endpoint more than its default 30 requests a minute from one address, so
   some tests may answer `429`; run one area at a time
   (`pnpm nx run wire-suite:run -- src/suites/oauth/userinfo.wire.test.ts`), or start the image
   with `docker run` and the rate limits of the `wire-suite` CI job. To keep the verified-account
   default, send the server's mail over SMTP to Mailpit (`axllent/mailpit`) and give the suite its
   HTTP API as `QAUTH_WIRE_MAIL_URL`.

2. **Start it.** The migration runner runs before the server does.

   ```bash
   docker compose up -d --build auth-server realm-origin
   ```

   `realm-origin` is the proxy that publishes port 3000: it sends `/ui/` to the ceremony app and the
   rest to the auth server. `suites/errors/ui-paths.wire.test.ts` checks that the auth server
   itself answers nothing under `/ui/`, so it fails through the proxy and passes in CI, which
   starts the auth server alone.

3. **Seed the realm and the client.** The seed command provisions clients into an existing realm
   and prints each generated secret once. It runs from this checkout, against the port the compose
   Postgres publishes: the migration-runner image holds only the runner.

   ```bash
   docker compose exec postgres psql -U qauth -d qauth \
     -c "INSERT INTO realms (name) VALUES ('master') ON CONFLICT (name) DO NOTHING"

   DATABASE_URL=postgresql://qauth:qauth_dev_password@localhost:5432/qauth \
     pnpm nx run infra-db:db:seed-oauth-clients -- \
     --manifest="$PWD/apps/wire-suite/seed/clients.json"
   ```

   A second seed run skips the existing client and prints no secret; add `--rotate` after the
   manifest argument to issue a new one.

4. **Run the suite.**

   ```bash
   export QAUTH_BASE_URL=http://localhost:3000
   export QAUTH_WIRE_CLIENT_ID=wire-confidential
   export QAUTH_WIRE_CLIENT_SECRET=<the secret the seed printed>
   export QAUTH_WIRE_ALLOW_WRITES=1
   # Only for a target that sends its mail to Mailpit, as the CI job's does:
   # export QAUTH_WIRE_MAIL_URL=http://localhost:8025

   pnpm nx run wire-suite:run
   ```

   For the report the conformance matrix reads, add the JSON reporter:

   ```bash
   pnpm nx run wire-suite:run -- --reporter=default \
     --reporter=json --outputFile.json="$PWD/dist/wire-report.json"
   ```

   Then check that every stable operation has a wire test, as CI does. It reads
   `dist/wire-report.json`, so it needs a run of the whole suite, not one area:

   ```bash
   pnpm wire-coverage
   ```

**Running it again.** The rate-limit suite spends the registration budget, so a second run inside
the same `REGISTRATION_RATE_WINDOW` fails at its first registration with a `429`. Wait out the
window, or empty the local Redis: `docker compose exec redis redis-cli FLUSHALL`.

## The suite's own tests

`src/**/*.test.ts` (no `.wire.`) tests the configuration guard, the helpers and the operation
coverage. They need no server and run with the rest of the unit suite: `pnpm nx test wire-suite`.

## Not ported on purpose

The suite holds the core protocol checks. Wallet sign-in (OID4VP), ID-JAG, step-up, DPoP, token
exchange and private-key client authentication are off by default or need clients and keys the
seed does not provision; each area adds its own wire tests when it does.
