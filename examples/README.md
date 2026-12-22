# Examples

Three small programs on QAuth's SDKs, each one a pattern to copy. CI runs each
against the Docker Compose stack (`nx run examples:test-integration`), so they
stay true to the SDKs and the server of this checkout.

| Example        | SDK                          | What it shows                                                                                                                                  |
| -------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `guarded-api/` | `@qauth-labs/resource-guard` | A Fastify API that takes QAuth access tokens, Bearer or DPoP-bound, and answers by their scopes; it serves its protected resource metadata.    |
| `bff/`         | `@qauth-labs/node`           | A backend-for-frontend: redirect login, a server-side session, refresh, calls to the API with a DPoP-bound and an exchanged token, and logout. |
| `admin-ci/`    | `@qauth-labs/admin`          | A CI job that signs in as a service account and checks that a realm still matches the realm file committed to its repository.                  |

The guides on [docs.qauth.dev](https://docs.qauth.dev/sdks/) walk through each
one. In your own project, depend on the published packages
(`npm install @qauth-labs/resource-guard`) at the version of your QAuth server:
each SDK carries QAuth's version.

## Run them

You need Docker with Compose 2.24.4 or later, Node 26 and pnpm, from the
repository's root.

1. Start QAuth with the examples' overlay (`compose.examples.yml`: the admin
   API, sign-up without a verified address, one-minute tokens, raised rate
   limits). `realm-origin` is `http://localhost:3000`: it brings up the auth
   server and the ceremony app, whose pages people sign in on. A production
   boot needs a key-encryption key:

   ```sh
   pnpm install
   export KEK="$(openssl rand -base64 32)" SESSION_COOKIE_SECRET="$(openssl rand -base64 48)"
   export COMPOSE_FILE=docker-compose.yml:examples/compose.examples.yml
   docker compose up -d --build realm-origin admin-relay
   ```

2. Seed the examples' clients (`stack/clients.json`). The command prints each
   client's secret once: keep the one of `examples-bff`.

   ```sh
   docker compose cp examples/stack/clients.json auth-server:/tmp/examples-clients.json
   docker compose exec auth-server tsx src/seed-oauth-clients.ts --manifest=/tmp/examples-clients.json
   ```

3. The guarded API, on `http://localhost:4000`:

   ```sh
   pnpm --dir examples guarded-api
   ```

   Get a token as the `examples-api-caller` service and call it:

   ```sh
   TOKEN=$(curl -s -u "examples-api-caller:<its secret>" http://localhost:3000/oauth/token \
     -d grant_type=client_credentials -d scope=notes:read -d resource=http://localhost:4000 | jq -r .access_token)
   curl -s http://localhost:4000/notes -H "Authorization: Bearer $TOKEN"
   ```

4. The BFF, on `http://localhost:4001`. Make an account first: QAuth's
   sign-in page offers no "Create account" here, because the seeded client may
   not start one (its `hosted_flows` name no `register`), and the page would
   mail a code, which this stack does not deliver.

   ```sh
   curl -s http://localhost:3000/auth/register -H 'Content-Type: application/json' \
     -d '{"email":"you@example.com","password":"<a long password of your own>"}'
   QAUTH_CLIENT_SECRET=<the secret of examples-bff> pnpm --dir examples bff
   ```

   Then open the BFF in Chrome or Firefox, which keep a `Secure` cookie over
   plain http on `localhost`, sign in as that account, allow the access, and use
   the links.

5. The admin CI job. Make its key pair, give QAuth the public half as a
   service account with the `viewer` role, and find the realm's id:

   ```sh
   pnpm --dir examples admin-ci:make-key ci
   docker compose cp examples/ci.jwks.json auth-server:/tmp/ci.jwks.json
   docker compose exec auth-server tsx src/service-accounts.ts create \
     --name examples-ci --client-id examples-ci --jwks /tmp/ci.jwks.json --grant viewer@master
   docker compose exec postgres psql -U qauth -d qauth -tAc "SELECT id FROM realms WHERE name = 'master'"
   ```

   Then export the realm, and check it against the file:

   ```sh
   export QAUTH_ISSUER=http://localhost:3000 QAUTH_ADMIN_URL=http://127.0.0.1:3003 \
     QAUTH_REALM_ID=<the id> QAUTH_CLIENT_ID=examples-ci QAUTH_PRIVATE_KEY_FILE=ci.jwk
   pnpm --dir examples admin-ci export master.json
   pnpm --dir examples admin-ci check master.json   # exit 0: the realm matches
   ```

   Edit a client's `name` in `master.json` and run `check` again: it exits 1
   and names the change.

Stop the stack with `docker compose down --volumes`.

## The end-to-end test

`nx run examples:test-integration` does all of the above on its own: it builds
the images from this checkout, starts the stack under a Compose project of its
own on free ports, provisions the clients and the service account with the
image's commands, runs each example and drives it, and removes the stack.

- `e2e/guarded-api.e2e.ts`: the metadata, the challenge without a token, a
  read with `notes:read`, a write refused without `notes:write` and accepted
  with it.
- `e2e/bff.e2e.ts`: a browser without JavaScript signs in and consents on the
  ceremony app's pages, through the BFF and the realm origin, holds one cookie, uses the API through the BFF (DPoP-bound
  token, refresh, token exchange with the BFF named as actor), never sees a
  token, and signs out.
- `e2e/admin-ci.e2e.ts`: export, a check that matches, a check that finds the
  edited client, a usage error, and no token or key in the job's output.

`nx run examples:test` runs the unit tests, which need no server.
