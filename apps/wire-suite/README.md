# wire-suite

Black-box tests that talk to a **running** QAuth over HTTP and nothing else. They guard the
wire-level stability promise of [ADR-018 §5](../../docs/adr/018-1-0-scope-and-stability.md): what
a client sees on the wire, whatever the server is written in.

CI builds the auth-server image from the pull request, starts it with Postgres and Redis, and
runs this suite against it (the `wire-suite` CI job). Then it starts the image a second time, with
`AUTHORITY_TREE_ENABLED=true`, and runs the project `authority-tree` against that server
([below](#the-server-with-the-authority-tree-on)). The JSON reports of both runs
join the unit suite's in the [conformance matrix](../../docs/conformance/README.md), so a wire
test that cites a registered spec section counts as evidence for that row.

## Rules

- **No server code.** The suite may use `fetch`, `jose` and its own helpers, and no workspace
  project. `nx lint` enforces it in both directions: `scope:wire-suite` may depend on no project,
  and no project may depend on it (`.oxlintrc.json`). A helper shared with the server could
  carry the same encoding bug on both sides and hide it.
- **Configured only through the environment** (below). The suite refuses to start without
  `QAUTH_WIRE_ALLOW_WRITES=1`, because it signs users up and uses clients on the server it
  targets.
- **A run has one account, from hosted sign-up** (the project `authority-tree` has
  [two](#the-server-with-the-authority-tree-on)). The global setup signs it up
  (`src/fixtures/sign-up.ts`: `prompt=create`, the code from the mail sink, a new password), and a
  test takes it from `signInAccount()` or `newBrowser()`. Do not sign up another one in a test: the
  server mails at most ten codes an hour for one address the suite connects from
  ([ADR-017](../../docs/adr/017-first-party-login.md) Decision 5), and no setting raises that. A test
  that needs a state of its own takes a new browser or a new client, and one that needs the consent
  step asks for it with `prompt=consent`.
- **Clients come from `seed/clients.json` only**, and those of `suites/authority-tree/` from
  `seed/authority-tree.json`. The run provisions them with the operator seed
  command before the suite starts. The one exception is `suites/registration/`, which tests
  dynamic registration itself: it registers clients, and uses one only to show that the secret it
  was issued authenticates. No other suite uses a client the server's routes created.
- **Every stable operation has a wire test, and the test's title says which (#535).** A
  `describe` or `it` title carries each operation the test checks, written exactly as
  `apps/docs-site/public/openapi.json` lists it: `[POST /oauth/token]`, `[GET /a/{id}]`. A tag on a
  `describe` covers every test inside it, and a title may carry several. Tag only what the test
  checks: a fixture that signs an account up does not test sign-up, and the error-format
  suite tags nothing, so each operation has its own home. `scripts/wire-coverage.mjs` reads the
  document and this suite's JSON report, and fails when a stable operation has no passing test
  that tags it, or a tag names no operation. CI runs it after the suite, in the
  `conformance-matrix` job (`pnpm spec-matrix` runs it last); after a local run with the JSON
  reporter (below), `pnpm wire-coverage` does the same. An `experimental` operation is exempt: a
  default deployment does not serve it, which `suites/experimental/` checks. The Authority Tree's
  own routes (`/agent/`, `/agent-sessions`, `/agent-tokens`) are experimental and need a tagged test
  all the same, in `suites/authority-tree/`: `src/operation-coverage.test.ts` reads the titles there,
  and refuses a test there that is turned off (`.skip`, `.todo`).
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
  `sequence.groupOrder` in `vitest.wire.config.mts`). It spends the sign-up budget of the
  address the suite connects from, which would refuse every sign-up after it.
- **`src/suites/authority-tree/**` runs against a server of its own**, in the Vitest project
  `authority-tree`, and nothing else does. The other suites show what a default deployment hides,
  and these what the Authority Tree refuses and gives.

## The server with the Authority Tree on

`suites/authority-tree/` tests agents from outside, as a client in any language meets them
([ADR-014](../../docs/adr/014-agent-authority-tree.md) "Phasing"): how a root is granted and
renewed, how an agent starts another, the most a child may have, who the tokens say acts, what the
resource of a leaf learns, what the consent step of a root shows, what ends a tree or a part of it,
and who may call the owner's routes. Each refusal of a spawn has a case of its own, which keeps every
rule but one.

- **The project exists only while `QAUTH_WIRE_AUTHORITY_TREE_BASE_URL` is set.** Without it the run
  says that the project is skipped. CI asks for it by name (`--project authority-tree`), which fails
  when it is skipped.
- **It refuses any other server.** Its global setup reads the metadata of the server and stops unless
  that lists `authorization_details_types_supported`, which a server does only while the switch is on.
  Most cases are refusals, and another server would refuse them too, for another reason.
- **It has two accounts of its own.** The second server has a database and a Redis of its own, so the
  setup signs them up there. Every test signs in with the first (`signInAccount()`), but for those of
  `owner-routes.wire.test.ts`. A person who signs out everywhere, withdraws a consent or ends every
  agent session ends what the other files hold at that moment too, so that file has the second account
  (`ownerAccount()`) to itself. Put a test of such a call there. Each sign-up mails a code, so one
  server takes five runs an hour.
- **Every client signs.** `seed/authority-tree.json` holds the agent types `lead`, `reviewer` and
  `solo` and the ordinary clients `notes-api`, a resource server, and `notes-app`, an app, and no key.
  Each start makes new keys (`scripts/authority-tree-server/keys.mjs`).
- **After an end, ask introspection** (`active()`): it reads the ledger, so no test waits for the
  denylist. An approval within two seconds of the end of every agent session still counts as one from
  before it, so wait those out before the next one.
- **The contract is written out by hand** in `src/helpers/` and `src/fixtures/authority-tree.ts`: the
  JWT `typ` values, the type of `authorization_details` and the grant. A constant that is wrong on the
  server fails here.
- **A test decodes an access token only to check what the server signed.** A client must not: to it
  the token is opaque (RFC 9068 §6).
- **A store that does not answer (`503`) cannot be made from outside.** The integration tests of the
  auth server have that case.

`scripts/authority-tree-server/server.sh` holds the whole start-up: the database, the migrations, the
keys, the seed and the container, with the rate limits raised, as most requests here are refused and
the server counts those for the address. Its header lists the settings. After step 2 below, with the
two images built and the Redis port published:

```bash
docker build -f apps/auth-server/Dockerfile -t qauth/auth-server:wire .
docker build -f apps/migration-runner/Dockerfile -t qauth/migration-runner:wire .

SERVER_IMAGE=qauth/auth-server:wire MIGRATION_IMAGE=qauth/migration-runner:wire \
DATABASE_URL="postgresql://qauth:<your DB_PASSWORD>@localhost:5432/qauth" \
REDIS_URL="redis://:<your REDIS_PASSWORD>@localhost:6379" \
  scripts/authority-tree-server/server.sh start

export $(scripts/authority-tree-server/server.sh env)
export QAUTH_WIRE_ALLOW_WRITES=1 QAUTH_WIRE_MAIL_URL=http://localhost:8025
pnpm nx run wire-suite:run -- --project authority-tree
```

The container uses the host's network, so this needs Docker on Linux, `psql`, and a mail sink on
port 1025 (`SMTP_HOST` and `SMTP_PORT` name another).

## Configuration

| Variable                     | Required | Meaning                                                                                                                                                                                                                                                                                                                                      |
| ---------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `QAUTH_WIRE_ALLOW_WRITES`    | yes      | Must be exactly `1`. Confirms the server may be written to.                                                                                                                                                                                                                                                                                  |
| `QAUTH_BASE_URL`             | yes      | The server's issuer identifier, e.g. `http://localhost:3000`. Discovery must report it as is.                                                                                                                                                                                                                                                |
| `QAUTH_ADMIN_URL`            | no       | Where admin operations go. Defaults to `QAUTH_BASE_URL`.                                                                                                                                                                                                                                                                                     |
| `QAUTH_WIRE_CLIENT_ID`       | yes      | The confidential client from `seed/clients.json`: `wire-confidential`.                                                                                                                                                                                                                                                                       |
| `QAUTH_WIRE_CLIENT_SECRET`   | yes      | Its secret, as the seed command printed it.                                                                                                                                                                                                                                                                                                  |
| `QAUTH_WIRE_SSF_TRANSMITTER` | no       | `1` when the target's realm runs the SSF transmitter; the metadata suite then checks the document, and that its `jwks_uri` holds the SET keys apart from the realm JWKS, instead of the `404` problem, and the error suite checks that `/ssf/stream` refuses a request without a receiver token with a `401` problem and a Bearer challenge. |
| `QAUTH_WIRE_MAIL_URL`        | no       | The HTTP API of the Mailpit instance the target sends its mail to, e.g. `http://localhost:8025`. The run's account is signed up with the code mailed there. Without it, every test that signs in fails and says so, and the rest still run.                                                                                                  |

For the project `authority-tree`, `QAUTH_WIRE_ALLOW_WRITES`, `QAUTH_WIRE_MAIL_URL` (here required)
and these, which `scripts/authority-tree-server/server.sh env` prints:

| Variable                              | Required | Meaning                                                                                                  |
| ------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------- |
| `QAUTH_WIRE_AUTHORITY_TREE_BASE_URL`  | no       | The issuer identifier of a server with the Authority Tree on. The project is skipped without it.         |
| `QAUTH_WIRE_AUTHORITY_TREE_KEYS_FILE` | yes      | A JSON file with the private key (JWK) of each client of `seed/authority-tree.json`, by its `client_id`. |

## Run it locally

You need Docker and a workspace install (`pnpm install`).

1. **Configure the stack.** Copy `.env.docker.example` to `.env` and fill in `KEK`,
   `DB_PASSWORD` and `REDIS_PASSWORD`, as the [Docker guide](https://docs.qauth.dev/operate/docker/) describes. Leave
   the signing keys unset: the first boot generates the realm's key set, as CI's run does. Then
   raise the rate limits
   for the run, as CI does — every request of the suite comes from one address, and the defaults
   allow three sign-ups and five sign-ins per window:

   ```bash
   RATE_LIMIT_MAX=10000
   REGISTRATION_RATE_LIMIT=100
   LOGIN_RATE_LIMIT=100
   INTROSPECT_RATE_LIMIT=1000
   ```

   The suite signs its account up on the hosted steps, so open the realm's sign-up switch, which is
   off by default and is read at the server's first boot:

   ```bash
   ALLOW_SIGN_UP=true
   ```

   Compose forwards only the settings it lists, and `TOKEN_RATE_LIMIT`, `AUTHORIZE_RATE_LIMIT`,
   `USERINFO_RATE_LIMIT`, `REGISTER_CLIENT_RATE_LIMIT` and `SMTP_*` are not among them. A full
   run sends the token endpoint more than its default 30 requests a minute from one address, so
   some tests may answer `429`; run one area at a time
   (`pnpm nx run wire-suite:run -- src/suites/oauth/userinfo.wire.test.ts`), or start the image
   with `docker run` and the rate limits of the `wire-suite` CI job.

   The sign-up mails a code, so the server needs a mail sink. Put one beside it in a file of your own
   outside the repository, e.g. `~/wire-mail.yml`, and add it to `COMPOSE_FILE` in `.env`
   (`COMPOSE_FILE=docker-compose.yml:/home/you/wire-mail.yml`):

   ```yaml
   services:
     auth-server:
       environment:
         EMAIL_PROVIDER: smtp
         SMTP_HOST: mailpit
         SMTP_PORT: '1025'
         SMTP_SECURE: 'false'
         SMTP_USER: wire-suite
         SMTP_PASSWORD: wire-suite
         SMTP_ALLOW_PLAINTEXT: 'true'
         SMTP_ALLOWED_HOSTS: mailpit
     mailpit:
       image: axllent/mailpit:v1.27.11@sha256:e22dce5b36f93c77082e204a3942fb6b283b7896e057458400a4c88344c3df68
       environment:
         MP_SMTP_AUTH_ACCEPT_ANY: '1'
         MP_SMTP_AUTH_ALLOW_INSECURE: '1'
       ports: ['127.0.0.1:8025:8025']
       networks: [qauth-network]
   ```

2. **Start it.** The migration runner runs before the server does.

   ```bash
   docker compose up -d --build auth-server realm-origin mailpit
   ```

   `realm-origin` is the proxy that publishes port 3000: it sends `/ui/` to the ceremony app and the
   rest to the auth server. `suites/errors/ui-paths.wire.test.ts` checks that the auth server
   itself answers nothing under `/ui/`, so it fails through the proxy and passes in CI, which
   starts the auth server alone.

3. **Seed the realm and the clients.** The seed command provisions clients into an existing realm
   and writes each generated secret once, to a new file it names. It runs from this checkout, against the port the compose
   Postgres publishes: the migration-runner image holds only the runner.

   ```bash
   docker compose exec postgres psql -U qauth -d qauth \
     -c "INSERT INTO realms (name) VALUES ('master') ON CONFLICT (name) DO NOTHING"

   DATABASE_URL="postgresql://qauth:<your DB_PASSWORD>@localhost:5432/qauth" \
     pnpm nx run infra-db:db:seed-oauth-clients -- \
     --manifest="$PWD/apps/wire-suite/seed/clients.json"
   ```

   A second seed run skips the existing clients and makes no secret; add `--rotate` after the
   manifest argument to issue a new one.

4. **Run the suite.**

   ```bash
   export QAUTH_BASE_URL=http://localhost:3000
   export QAUTH_WIRE_CLIENT_ID=wire-confidential
   export QAUTH_WIRE_CLIENT_SECRET=<the secret in the file the seed named>
   export QAUTH_WIRE_ALLOW_WRITES=1
   export QAUTH_WIRE_MAIL_URL=http://localhost:8025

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

**Running it again.** The rate-limit suite spends the ten codes an hour the server mails for one
address, so a second run inside that hour cannot sign its account up: every test that signs in fails
and names the `429`. Wait out the hour, or empty the local Redis:
`docker compose exec redis redis-cli FLUSHALL`.

## The suite's own tests

`src/**/*.test.ts` (no `.wire.`) tests the configuration guard, the helpers and the operation
coverage. They need no server and run with the rest of the unit suite: `pnpm nx test wire-suite`.

## Not ported on purpose

The suite holds the core protocol checks. Wallet sign-in (OID4VP), ID-JAG and step-up are off by
default or need clients the seed does not provision; each area adds its own wire tests when it does.
DPoP and private-key client authentication are tested for agents alone, on the server with the
Authority Tree on.
