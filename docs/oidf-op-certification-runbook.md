# OIDF OP Certification Runbook — QAuth (Basic OP + Config OP)

**Date:** 2026-07-20 · **anchors re-verified against `main` 2026-07-25** · **key steps re-verified for the key store 2026-11-03**
**Applies to:** QAuth OAuth 2.1 / OIDC server (TypeScript · Fastify · Nx), repo `qauth-labs/qauth`
**Target certifications:** OpenID Foundation **Basic OP** (bundling **Config OP**)
**Related work:** gap analysis #286 · RS256 ID-token signing #309 · POST authorize/userinfo + `auth_time` #310 · login-bounce rework #319 · `prompt=none` #318

> **Re-verification note (2026-07-25).** Every `file:line` anchor below was re-checked against `main` after the `release/260725` merge. `authorize.ts` and `schemas/oauth.ts` shifted substantially (#319 rewrote the login-bounce path) and their anchors are corrected throughout. Three changes landed after the first draft and are folded in: **#319** adds a Redis-backed, single-use, 10-minute pending-authorization stash on the unauthenticated authorize path (new **Prerequisite 4** — read it before starting a run), **#318** makes `prompt=none` return `login_required`, and the **`request_uri` metadata defect flagged in Step 7 has been fixed** rather than left as a run-time risk.

## Purpose

This runbook takes an operator top-to-bottom from a clean deployment to a submitted OIDF certification request. It covers generating the signing keys QAuth needs, configuring the environment, deploying and smoke-verifying the OIDC surface, registering the conformance client, driving the OpenID Foundation conformance suite through the **Basic OP** and **Config OP** plans, working the residual-uncertainty checklist from the #286 gap analysis, and exporting results for submission (including fees, membership, and the open-source fee-waiver path). Every QAuth-specific claim is anchored to `file:line` in the repo; every step that only a live suite settles is flagged **[RE-CHECK AT RUN TIME]**. Because the conformance suite evolves, re-verify the drift-flagged items against the certified snapshot before the publishable run (see the closing section).

---

## Prerequisites

Confirm all of these **before** touching the suite — a wrong pre-flight wastes an entire run.

1. **#309 merged (RS256 signing).** The RS256 ID-token path is merged. Since #491 a realm signs its ID tokens with RS256 when its key store holds an RS256 `token_signing` key: a fresh deployment generates one, and an upgraded deployment gets one from `JWT_RS256_PRIVATE_KEY` (Step 2) or `auth-server:keys:create`. Without RS256, QAuth signs ID tokens EdDSA-only, and the Basic OP `id_token` signature test **hard-fails**.
2. **#309 (RS256) and #310 (POST `/authorize`, POST `/userinfo`, `auth_time`) merged.** Both are on `main` as of 2026-07-20 (#310 via PR #312). They satisfy the suite's `id_token`-signature, POST-endpoint, and `max_age` / `auth_time` modules. **Deploy a build from `main` at or after these merges** — an earlier build signs EdDSA-only, lacks POST `/authorize` and POST `/userinfo`, and emits no `auth_time`, each a hard-fail.
3. **A publicly reachable HTTPS deployment with a publicly-trusted certificate.** When testing an OP, the suite acts as the RP: it fetches your discovery doc, JWKS, token, and userinfo endpoints server-to-server, and the browser is redirected between QAuth and the suite. A self-signed cert or a private host will fail. Point a real hostname at the deployment and set `JWT_ISSUER` to exactly that HTTPS origin (the `iss` in tokens must equal discovery `issuer`, byte-for-byte).
4. **Redis reachable, and the login bounce understood (#319, landed 2026-07-25 — after this runbook's first draft).** The unauthenticated `/oauth/authorize` path no longer nests the whole authorize query inside `return_to`. It parks the authorize URL in Redis under a 43-character CSPRNG handle and redirects to `/ui/login?return_to=%2Fui%2Fresume%2F<handle>`; after sign-in, `/ui/resume/:handle` swaps it back (`apps/auth-server/src/app/helpers/pending-authorization.ts`). Three consequences for a certification run:
   - **The stash is single-use and expires after 10 minutes** (`PENDING_AUTHORIZATION_TTL_MS`, `apps/auth-server/src/app/constants/security.ts:101`). Suite modules pause on **Browser Interaction → Visit**; if you leave one parked past ten minutes before completing login, the handle is gone and you land on the "expired" page instead of the authorization request. That reads as an `INTERRUPTED` module, not a QAuth defect — **re-run the module rather than debugging the server.** Likewise, replaying a login URL from browser history will not work: the handle is burned on read.
   - **Redis is on the pre-authentication path — and already was before #319.** The Redis-backed `@fastify/rate-limit` plugin is registered app-wide (`apps/auth-server/src/app/plugins/rate-limit.ts:25-34`) at `apps/auth-server/src/app/app.ts:931`, ahead of both AutoLoad sweeps (lines 294 and 301), and `RATE_LIMIT_ENABLED` defaults to `true` (`libs/server/config/src/lib/schemas/rate-limit.ts:12-15`) — so unauthenticated requests already reached Redis before this change existed. What #319 adds is the first _caller-influenced_ pre-auth **write**. That write degrades rather than 500s — a failed stash falls back to the old inline `return_to` (`apps/auth-server/src/app/helpers/pending-authorization.ts:299`), and a failed read renders the "expired" page (`pending-authorization.ts:245`) — but the fallback reintroduces the multi-kilobyte `Location` header the change exists to avoid, which a reverse proxy in front of the deployment will reject with a 414/400 before the login page renders. And it only covers a stash operation failing on its own: `skipOnError` is left at its default `false`, so an instance-wide Redis outage fails the request at the rate-limiter's `onRequest` hook, before any route handler and therefore before any fallback runs. Confirm Redis is actually reachable from the deployment; do not rely on the fallback.
   - **A `state` over 16 KB is now a `400 invalid_request`** at the authorization endpoint (`PENDING_AUTHORIZATION_MAX_URL_BYTES`, `security.ts:131`), rather than an oversized redirect. Well below anything the suite sends, but worth knowing if you hand-test with a pathological `state`.

The rest of the deployment env (DB, Redis, email, rate limits, environment-policy per ADR-008) is documented in `.env.example`, `docs/docker.md`, and `docs/environment-authorization.md` — follow those; this runbook only adds the JWT/conformance-specific configuration.

---

## Step 1 — Get an RS256 key into the realm's key store

Since 0.2 the signing keys live in each realm's encrypted key store, wrapped with the KEK (`KEK` or `KEK_PATH`, see [Keys](https://docs.qauth.dev/operate/keys/#the-kek)). The certification run needs the realm to hold an RS256 `token_signing` key, which then signs every ID token. Which case is yours:

| Deployment                                           | RS256 key                                                   | Do                                                                                                                               |
| ---------------------------------------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Fresh 0.2 deployment, no key variables               | Generated at the first boot, with the Ed25519 key           | Nothing; go to Step 2                                                                                                            |
| Upgraded from 0.1, which had `JWT_RS256_PRIVATE_KEY` | Imported from the variable at the first boot                | Nothing; go to Step 2                                                                                                            |
| Upgraded from 0.1 without an RS256 key               | None: ID tokens are EdDSA-only and the suite **hard-fails** | Create one ([c](#c-or-create-the-rs256-key-in-the-key-store)), or import one ([b](#b-rs256-rsa-3072--for-a-realm-that-has-none)) |

### What QAuth actually imports (verified)

The key boot step parses each key variable with `node:crypto` `createPrivateKey`, derives the public half with `createPublicKey`, and stores the private key as PKCS#8 DER in the key store (`libs/server/keys/src/lib/environment-keys.ts:183, 209, 223`). The JWT plugin holds no key since #491; the signer signs (`apps/auth-server/src/app/app.ts:585` registers the JWT plugin, `:817` the signer).

Therefore:

- **Private keys: PKCS#8 PEM recommended** — first line `-----BEGIN PRIVATE KEY-----`. The key boot step also reads an RSA key in PKCS#1 PEM (`-----BEGIN RSA PRIVATE KEY-----`) and stores it as PKCS#8, but a 0.1 release refuses PKCS#1, so keep PKCS#8 while you may roll back.
- **Public keys (optional) MUST be SPKI PEM** — first line `-----BEGIN PUBLIC KEY-----`. QAuth derives the public key from the private key if you omit it.
- **RSA MUST be ≥2048-bit; make it 3072.** The key boot step refuses a key under 2048 bits, and every boot warns about one under 3072 (#1251). The conformance test fixture uses exactly `rsa` `modulusLength: 2048` exported pkcs8/pem, ed25519 as pkcs8/spki, example kid `'rsa-2026'` (`apps/auth-server/src/app/routes/oauth/oidc-conformance.test.ts:54-57, 61-63, 68`).
- **A KEK must be set** whenever a key variable is imported, in every environment: the boot stops without one.

> **Format note:** `openssl genpkey` (below) emits PKCS#8 on every OpenSSL version, which is why it is the recommendation here. `openssl genrsa` emits PKCS#8 since **3.0** (`-traditional` gives PKCS#1) and PKCS#1 on **1.1.x and earlier**. To convert an existing PKCS#1 key: `openssl pkcs8 -topk8 -nocrypt -in old.pem -out jwt-rs256-private.pem`.

### (a) EdDSA (Ed25519) — optional; generated when unset; signs access tokens (and ID tokens when RS256 absent)

Since 0.2.11 hybrid signing is on by default (#1195), and a lone Ed25519 key in `JWT_PRIVATE_KEY` then stops the boot. Leave it unset, and the first boot generates a P-384 key with its ML-DSA-87 and SLH-DSA-SHA2-128f keys; or set `HYBRID_SIGNING_ENABLED=false` to sign with this key.

```bash
openssl genpkey -algorithm ed25519 -out jwt-ed25519-private.pem
# optional matching public key (derived if omitted):
openssl pkey -in jwt-ed25519-private.pem -pubout -out jwt-ed25519-public.pem
```

### (b) RS256 (RSA-3072) — for a realm that has none

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out jwt-rs256-private.pem
# optional matching public key (derived if omitted):
openssl pkey -in jwt-rs256-private.pem -pubout -out jwt-rs256-public.pem
```

### Verify format before deploying

```bash
head -1 jwt-ed25519-private.pem   # expect: -----BEGIN PRIVATE KEY-----
head -1 jwt-rs256-private.pem      # expect: -----BEGIN PRIVATE KEY-----  (PKCS#8, which every release reads)
openssl pkey -in jwt-rs256-private.pem -noout -text | head -1   # "Private-Key: (3072 bit ...)"
```

Set the file as `JWT_RS256_PRIVATE_KEY_PATH` (Step 2). The first boot imports it into the key store; from then on the variable signs nothing, and a new key in it replaces the stored one at the next boot.

### (c) Or create the RS256 key in the key store

Instead of generating a key file, let the server create the key in the realm's key store. On a host that holds the KEK, with the server's environment ([Keys](https://docs.qauth.dev/operate/keys/#adding-a-key-auth-serverkeyscreate)):

```bash
# From a checkout:
pnpm nx run auth-server:keys:create --purpose=token_signing --algorithm=RS256
# In the auth-server image, from /app (Docker Compose: docker compose exec auth-server …):
tsx src/keys-create.ts --purpose token_signing --algorithm RS256
```

It prints the new key as one JSON line with its `kid` (the RFC 7638 thumbprint of its public key) and exits `0`. Every process reads the realm's key list again within a minute, and from then on signs ID tokens with RS256; Step 3a shows it. The private key never leaves the key store, so leave `JWT_RS256_PRIVATE_KEY` unset: a key in it would replace this one at the next boot. A realm that already has an active RS256 key refuses a second one (exit `1`).

---

## Step 2 — Configure the environment

Names verified in `libs/server/config/src/lib/schemas/jwt.ts` and the KEK keys of the configuration registry (`libs/server/config/src/lib/registry/keys/kek.ts`); the signer and its key boot step are registered at `apps/auth-server/src/app/app.ts:817`.

| Env var                                                     | Required?                                                    | Meaning / notes                                                                                                                                                                                                                                                                                                                                                                              | Source                  |
| ----------------------------------------------------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `JWT_ISSUER`                                                | **Yes**                                                      | Public issuer URL; must be a valid URL. Sets the `iss` claim, the base for every well-known URL, and the RFC 9207 `iss` redirect param. Use the exact public HTTPS origin the suite reaches. A single trailing slash is stripped (`resolveIssuerIdentifier`, `apps/auth-server/src/app/helpers/discovery.ts:366-367`); prefer **no** trailing slash so the compared value is byte-identical. | `jwt.ts:124`            |
| `KEK` **or** `KEK_PATH`                                     | **Yes**                                                      | The key-encryption key that wraps every key in the key store: the base64 of 32 random bytes (`openssl rand -base64 32`), or a file holding it. The boot stops without one in production, and whenever a key variable must be imported. Keep it apart from the database backups.                                                                                                              | `kek.ts`                |
| `JWT_PRIVATE_KEY` **or** `JWT_PRIVATE_KEY_PATH`             | No                                                           | EdDSA private key (PKCS#8 PEM), inline or path, imported into the realm's key store; unset, a fresh deployment generates its keys.                                                                                                                                                                                                                                                           | `jwt.ts:65-71, 156-168` |
| `JWT_PUBLIC_KEY` / `JWT_PUBLIC_KEY_PATH`                    | No                                                           | EdDSA public key (SPKI PEM). Derived if omitted.                                                                                                                                                                                                                                                                                                                                             | `jwt.ts:77-83`          |
| `JWT_RS256_PRIVATE_KEY` **or** `JWT_RS256_PRIVATE_KEY_PATH` | **Yes for conformance**, unless the realm holds an RS256 key | RS256 private key (PKCS#8 PEM), imported into the realm's key store, which then signs ID tokens with RS256 and publishes the RSA JWK. A realm with no RS256 key ⇒ EdDSA-only ⇒ OIDF suite **hard-fails**.                                                                                                                                                                                    | `jwt.ts:93-99`          |
| `JWT_RS256_PUBLIC_KEY` / `JWT_RS256_PUBLIC_KEY_PATH`        | No                                                           | RS256 public key (SPKI PEM). Derived if omitted.                                                                                                                                                                                                                                                                                                                                             | `jwt.ts:106-111`        |
| `JWT_RS256_KID`                                             | Recommended                                                  | Stable `kid` for the RSA JWK (e.g. `rsa-2026`). Without it the key's `kid` is its RFC 7638 thumbprint. The key boot step refuses a new key whose configured `kid` already names a stored key.                                                                                                                                                                                                | `jwt.ts:113-118`        |

**Path-vs-inline precedence:** if both a `_PATH` and an inline value are set, the **file wins** (`resolveKey`, `jwt.ts:32-49`). For containers, mount the PEMs and use the `_PATH` variants:

```bash
JWT_ISSUER=https://auth.example.com
KEK_PATH=/run/secrets/qauth-kek
# Only to import keys you generated (Step 1a/1b); a fresh realm generates its own:
JWT_PRIVATE_KEY_PATH=/run/secrets/jwt-ed25519-private.pem
JWT_RS256_PRIVATE_KEY_PATH=/run/secrets/jwt-rs256-private.pem
JWT_RS256_KID=rsa-2026
```

After the first good boot the key store holds the keys: the boot log's `realm keys ready` line names each imported key, and each boot warns while a key variable is still set. Remove the private key variables once you no longer need them for a rollback ([Upgrades](https://docs.qauth.dev/operate/upgrades/#remove-the-key-variables)).

> **Resolved 2026-07-25 (#286):** the RS256 vars are now documented in `.env.example` alongside the EdDSA block, including the PKCS#1-vs-PKCS#8 pitfall and the `openssl genpkey` recipe. Earlier readings of this runbook noted them as schema-supported but undocumented.

---

## Step 3 — Deploy and smoke-verify

Deploy the build (both #309 and #312) with the Step 2 env, then run these against the **live** issuer. `export ISSUER=https://auth.example.com` first.

### (a) Discovery advertises RS256

```bash
curl -sS "$ISSUER/.well-known/openid-configuration" \
  | jq '{issuer, id_token_signing_alg_values_supported, jwks_uri, token_endpoint_auth_methods_supported}'
```

Expect `id_token_signing_alg_values_supported` = `["RS256","EdDSA"]` and `issuer` byte-identical to `JWT_ISSUER` (minus any trailing slash). This is sourced live from the realm's key store (`getIdTokenSigningAlgValuesSupported(realm)`), so `["EdDSA"]` here means the realm holds no RS256 key — import or create one before proceeding (Step 1b or 1c).

### (b) JWKS has a distinct RSA key

```bash
curl -sS "$ISSUER/.well-known/jwks.json" | jq '.keys[] | {kty, kid, alg, use}'
```

Expect ≥2 entries: one `kty:"OKP"` (Ed25519) and one `kty:"RSA"` (`alg:"RS256"`), each with its own `kid` (`JWT_RS256_KID` when set, else the key's thumbprint). Every token names its key in the same `kid` header (#491), so the RS256 ID token resolves by the RSA kid.

### (c) Manual code + PKCE round trip (optional sanity)

`/oauth/authorize` requires an authenticated end-user — a `__Host-qauth_session` cookie or a legacy Bearer (`authorize.ts:275-283`) — so a full round trip needs a test user logged in at `$ISSUER/ui/login` first.

```bash
# 1. PKCE pair (S256 is hard-required — oauth.ts:37)
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '=')

# 2. In a browser: log in at $ISSUER/ui/login, then visit:
#    $ISSUER/oauth/authorize?response_type=code&client_id=<CID>&redirect_uri=<CB>
#    &scope=openid%20profile%20email&state=xyz&nonce=n1
#    &code_challenge=$CHALLENGE&code_challenge_method=S256
#    Consent, then read ?code=... from the redirect.

# 3. Exchange (confidential, client_secret_basic):
curl -sS -X POST "$ISSUER/oauth/token" \
  -u "<CID>:<SECRET>" \
  -d grant_type=authorization_code -d code=<CODE> \
  -d redirect_uri=<CB> -d code_verifier=$VERIFIER | jq .
```

Confirm the returned `id_token` header decodes to `{"alg":"RS256","kid":"<the RSA key's kid>"}` (`JWT_RS256_KID` for a key imported with it, else the key's thumbprint, as in the JWKS) and the payload carries `iss/aud/sub/exp/iat/nonce` (and `auth_time`).

---

## Step 4 — Register the conformance client

Route `apps/auth-server/src/app/routes/oauth/register.ts`; body schema `apps/auth-server/src/app/schemas/oauth.ts:321-336`.

**Facts that shape the client:**

- **Open registration** — no `initial_access_token` gate (`register.ts:28-38`); IP rate-limited (`register.ts:63-70`).
- Accepted fields (unknown keys stripped, `schema:307`; schema at `:309`): `redirect_uris` (`:311`), `grant_types` ⊆ `authorization_code|refresh_token|client_credentials` (`:312-315`), `response_types` = only `code` (`:316-319`), `token_endpoint_auth_method` ∈ `none|client_secret_basic|client_secret_post` (`:320-322`), `scope` (`:323`).
- **Confidential vs public:** `token_endpoint_auth_method: none` ⇒ public, no secret (`register.ts:136-148, 260-267`). Any other value ⇒ confidential, `client_secret` returned **once** in the 201 body (`register.ts:145-148, 286-288`, `Cache-Control: no-store`).
- **One confidential client covers both Basic OP auth methods.** The token endpoint infers the method from how credentials are presented and does **not** enforce it against the registered method — `extractClientCredentials` labels by presentation (`client-auth.ts:109-137`), `authenticateClient` only verifies the secret hash (`client-auth.ts:144-161`). So the same `client_id`/`client_secret` works for both `client_secret_basic` and `client_secret_post`.
- **Scope cap:** requested scopes must fall within the realm allowlist, which a new realm (or, after the upgrade that put the policies on the realm row, its first boot) seeds from `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` = exactly `openid profile email offline_access` (`libs/server/config/src/lib/schemas/auth.ts`; read by `dynamicRegistrationScopesOf` in `apps/auth-server/src/app/helpers/realm-policy-readers.ts`). Requesting those four always succeeds out of the box.
- **Redirect-URI exact match** at authorize time — no wildcards (`authorize.ts:169`, `client.redirectUris.includes(redirectUri)`). Register the callback **verbatim**.
- **Environment gate:** DCR clients are created `environment: 'production'` (`register.ts:190`), which permits **HTTPS redirect URIs only**; plain-HTTP `localhost` is rejected outside a `development` client (`authorize.ts:183-207`). The hosted suite callback is HTTPS, so this is fine.
- **No automatic error redirect for a DCR client.** Only a client an operator provisioned (`oauth_clients.provisioned_by_operator`, set by the `db:seed-oauth-clients` manifest) is trusted as an automatic redirect target (RFC 9700 §4.11.2). A client created through `POST /oauth/register`, from a CIMD document or through the developer `POST /api/clients` registered its own redirect URI. For such a client an error that would leave the issuer before any QAuth page is shown, including `login_required` for an unauthenticated `prompt=none`, is rendered on an issuer page (HTTP 400) with a link to the redirect URI instead of a 302 (`helpers/authorization-error.ts`). A module that expects that error on the `redirect_uri` fails with such a client. Use an operator-provisioned client for the run (below).

**Suite callback URL:** hosted = `https://www.certification.openid.net/test/a/<ALIAS>/callback`; self-hosted = `https://localhost.emobix.co.uk:8443/test/a/<ALIAS>/callback` (or your `BASE_URL`). Pick your `<ALIAS>` (globally unique on the hosted suite) first.

### Register a confidential client (recommended for Basic OP)

```bash
ISSUER=https://auth.example.com
ALIAS=qauth-basic          # your unique OIDF alias

curl -sS -X POST "$ISSUER/oauth/register" \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "OIDF Basic OP conformance",
    "redirect_uris": ["https://www.certification.openid.net/test/a/'"$ALIAS"'/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "client_secret_basic",
    "scope": "openid profile email offline_access"
  }' | jq .
```

Capture `client_id` and `client_secret` — the secret is shown **only once**.

**Public-client variant** (to also demonstrate the `none` path): set `"token_endpoint_auth_method": "none"`, drop the secret; PKCE is then mandatory (`register.ts:165-168`).

**Static vs dynamic in the suite:**

- **`static_client`** (recommended) — provision the client as an operator with the `db:seed-oauth-clients` manifest (`pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=<path>`; `grant_types: ["authorization_code", "refresh_token"]`, `response_types: ["code"]`, the suite callback in `redirect_uris`, and the four scopes above), then paste `client_id`/`client_secret` into the suite's static config. An operator-provisioned client keeps the automatic error redirects OpenID Connect requires, `prompt=none` included.
- **`dynamic_client`** — the suite calls `POST /oauth/register` itself per test; **no manual step**. QAuth's DCR can mint confidential clients (above), but a DCR client's no-UI errors are shown on the issuer rather than redirected (see the facts above), so modules that exercise `prompt=none` fail with it.

---

## Step 5 — Configure the OIDF suite (plan · variants · config JSON)

### Where to run

- **Hosted (use for the publishable run):** `https://www.certification.openid.net/` runs the current release; staging tracking `master` is at `https://staging.certification.openid.net/`. Log in with **Google or GitLab**.
- **Self-hosted (use for pre-flight iteration only):** open source, no cost.
  ```bash
  curl -O https://gitlab.com/openid/conformance-suite/-/raw/master/docker-compose-prebuilt.yml
  docker compose -f docker-compose-prebuilt.yml up
  # then visit https://localhost.emobix.co.uk:8443/   (add localhost.emobix.co.uk → 127.0.0.1 to /etc/hosts)
  ```
  Pin a release with `IMAGE_TAG=<tag>`; expose publicly with `BASE_URL=https://conformance.example.com:8443`.

**Recommendation:** iterate on self-hosted, then **reproduce and publish on the hosted instance on the current release** — the OIDF reviewer checklist verifies the plan version is "close enough" to the current suite version, that the plan is immutable, and that the zip came from the Certification Package button. The hosted run satisfies all three without argument.

### Plan + variants

Create plans from the **"Test an OpenID Provider"** section of the dropdown.

- **Basic OP** — UI: _"OpenID Connect Core: Basic Certification Profile Authorization server test"_, plan id `oidcc-basic-certification-test-plan`, certificationProfileName **"Basic OP"**.
- **Config OP** — plan id `oidcc-config-certification-test-plan`; tests only the discovery document, so it is essentially free once discovery is correct. **[RE-CHECK AT RUN TIME]** confirm the exact Config OP dropdown label in the live UI.

Variants:

- `response_type` = **code** (QAuth advertises only `code`).
- `response_mode` = **default** / query.
- `server_metadata` = **discovery** (QAuth publishes discovery — use it, don't hand-configure endpoints).
- `client_registration` = **static_client** with an operator-provisioned client (recommended; see Step 4), or **dynamic_client**, with which `prompt=none` modules fail.
- `client_auth_type` = **client_secret_basic** and **client_secret_post** — Basic OP requires both to be demonstrated. **[RE-CHECK AT RUN TIME]** whether one plan run covers both methods or whether you must run the plan **once per method** and publish both packages; plan for **two runs** if needed.

> Do **not** use the static_client loophole to dodge the RS256 signature test — RS256 is implemented (#309), so run the real signature test.

### Config JSON

The config form has **alias**, **description**, **publish**, and a **JSON** tab (edits sync both ways). The suite fetches `server.discoveryUrl` and either registers dynamically or uses the supplied `client`.

**3A — Dynamic (recommended):**

```json
{
  "alias": "qauth-basic",
  "description": "QAuth OP - Basic OP certification (dynamic registration)",
  "server": { "discoveryUrl": "https://auth.example.com/.well-known/openid-configuration" },
  "client": { "dynamicRegistration": true }
}
```

(You may add `"scope": "openid profile email offline_access"` under `client` if needed.)

**3B — Static (fallback):** pre-register the confidential client from Step 4 with the callback above, then:

```json
{
  "alias": "qauth-basic",
  "description": "QAuth OP - Basic OP certification (static client)",
  "server": { "discoveryUrl": "https://auth.example.com/.well-known/openid-configuration" },
  "client": { "client_id": "<client_id>", "client_secret": "<client_secret>" }
}
```

Set **publish** to allow results to be published for certification. Use the **JSON** tab for anything without a form field.

---

## Step 6 — Run Basic OP, then Config OP

1. Open the suite → **log in** (Google/GitLab).
2. **Create test plan** → pick Basic OP → set variants (Step 5) → paste config → **Start Test Plan**. The plan freezes its module list at creation.
3. For each module press **Run Test**. Interactive modules show **Browser Interaction → Visit** — complete QAuth's login + consent, then return to results. Some modules run the flow twice (re-consent / `prompt` / `max_age`) — repeat the login when asked. **Complete each interaction within 10 minutes of it appearing**: per Prerequisite 4, the parked authorization request expires after that and the module ends up `INTERRUPTED` for reasons unrelated to conformance.
4. **Read results:** each test ends `PASSED`, `WARNING`, `REVIEW`, `SKIPPED`, `FAILED`, or `INTERRUPTED`. Use **view logs** for the HTTP exchanges. `REVIEW` needs a human to confirm the captured page/response matches the expectation and that error messages are correct for both end users and RP developers.
5. **Iterate:** re-run individual failed modules after fixing QAuth.
6. **Gate to pass:** every test must be `PASSED`, `REVIEW`, `WARNING`, or `SKIPPED`. **You cannot certify with any `FAILED` or `INTERRUPTED` result.**
7. Repeat for the **Config OP** plan — it should pass off the same discovery doc.

---

## Step 7 — Residual-item checklist (mapped to QAuth)

Watch these during the run; each is anchored to QAuth code so you know the expected outcome and the one-line fix if it fails. (From the #286 gap analysis.)

- [ ] **`id_token` signature = RS256.** Discovery shows `["RS256","EdDSA"]` and tokens sign RS256. If EdDSA-only, the realm holds no RS256 key: import one (Step 1b, Step 2) or create one (Step 1c), then re-check Step 3a. _Hard-fail if wrong._
- [ ] **`auth_time` present** when `max_age` is requested (emitted since #310, now in `main`).
- [ ] **`prompt=none` while unauthenticated → expect `error=login_required` on the `redirect_uri`, not a login page (#318, landed 2026-07-25 — after this runbook's first draft).** OIDC Core §3.1.2.1 forbids any user-facing UI for `prompt=none`; QAuth now returns the error on the client's redirect URI instead of bouncing to `/ui/login` (`authorize.ts:284-292`, and the same check on the authenticated step-up path below it). Before #318 a silent-renewal request rendered a login form inside the client's hidden iframe and hung until timeout. If a module exercises `prompt=none`, this is the behaviour it should see — with an operator-provisioned client. A DCR, CIMD or `POST /api/clients` client gets the error on an issuer page instead (Step 4).
- [ ] **Both client-auth methods demonstrated** (`client_secret_basic` + `client_secret_post`) — one confidential client covers both (`client-auth.ts:109-137, 144-161`).
- [ ] **Optional `address` / `phone` scopes → expect SKIP/WARN.** `scopes_supported` = `['openid','profile','email','offline_access']` (`discovery.ts:29-34`); unsupported scopes are silently dropped (`filterRequestedScopes`, `authorize.ts:409`). No `address`/`phone` claims are ever returned. Nothing to fix.
- [x] **`request` / `request_uri` modules → expect SKIP/PASS. RESOLVED 2026-07-25 (#286), was the flagged risk.** `authorizeQuerySchema` is a plain `z.object` with default-strip and has no `request`/`request_uri` field (`schemas/oauth.ts:28-56`), so those params are silently stripped and QAuth does **not** return `request_not_supported` / `request_uri_not_supported`. The metadata used to advertise neither flag, which was an actual defect rather than merely a suite risk: RFC 8414 §2 and OIDC Discovery §3 default an omitted `request_parameter_supported` to `false` (matched reality) but an omitted `request_uri_parameter_supported` to **`true`** (did **not** — QAuth ignores `request_uri`), so the published document claimed a capability the server does not have. Both are now stated explicitly as `false` in `buildAuthorizationServerMetadata`, so **both** the OIDC and RFC 8414 documents carry them. Guarded by three tests, including one that parses a `request_uri`-bearing authorize query through the real schema so the advertised `false` cannot go stale if request-object handling is ever added.
- [ ] **`claims` request parameter (OIDCCClaimsEssential) → expect SKIP.** No `claims` field in `authorizeQuerySchema` (`oauth.ts:28-56`); discovery does not advertise `claims_parameter_supported` (defaults `false`, which matches reality — unlike the `request_uri` case above). Basic OP does not require it.
- [ ] **Authorization-code reuse → expect PASS (`invalid_grant`).** Codes are single-use: a successful exchange atomically flips `used` (`markUsed`, a compare-and-set, in the transaction that issues the tokens), and the token endpoint reads spent codes too (`findByCodeIncludingUsed`), so a reuse answers `invalid_grant`. Since #627 a reuse that is otherwise a valid request (same client, same `redirect_uri`, the right `code_verifier`, DPoP key and `resource`) also revokes everything the first exchange issued (OAuth 2.1 §4.1.3, RFC 6749 §4.1.2): the refresh-token family, so the refresh token from the first exchange stops working, and the access tokens, whose `jti` goes on the revocation denylist, so a module that calls UserInfo with the first access token after the replay gets `401 invalid_token`. Expect PASS there too. A WARNING would mean Redis could not record or revoke the token; the auth server logs that.
- [ ] **Config OP discovery fields present and `jwks_uri` resolves** (see Appendix). All required fields present.

---

## Step 8 — Export results and submit certification

**1. Produce the package.** With every test `PASSED/WARNING/REVIEW/SKIPPED`, make the plan **immutable** and use the **Certification Package** ("Publish for certification") button to download the results zip (it embeds logs and is auto-named vendor/software/profile/date — a missing name signals the button wasn't used or the plan wasn't immutable). **One zip per profile** — one for Basic OP, one for Config OP. **[RE-CHECK]** exact button label.

**2. Payment code (or fee waiver).**

- Pay at `https://openid.net/foundation/members/certifications/new` — enter **Entity Name, Deployment Name & Version, Implementer's Email**, pay via **PayPal or invoice**; save the **payment code** (required at submission).
- **Fees:** OpenID Connect = **$700 member / $3,500 non-member per new deployment**, and one payment covers "as many profiles as you choose within a calendar year" — so **Basic OP + Config OP are covered by a single OIDC fee**.
- **Member-rate eligibility:** the reviewer checklist verifies the **owner of the implementation** is a current member. An **Individual Contributor is NOT a membership** (no discount) — you need an **Individual (~$50)** or an **entity** membership (**Non-Profit ~$250 / Corporate 1–25 ~$1,000**). Certify as **QAuth Labs** (the implementation owner). **[RE-CHECK]** exact 2026 dues.
- **Open-source waiver (optional):** QAuth may qualify under the OIDF Open-Source Project Certification Policy. Apply by emailing **certification@oidf.org**: the request must meet all normal requirements, the requester must be responsible for the deployment, and you must assert that **none of the primary maintainers are compensated by an employer for their work on the project**. Case-by-case; membership/application still applies; not guaranteed.

**3. Submit.** At `https://submissions.openid.net/` provide: contact email, entity name, deployment name + **version** (mandatory), regulatory regime (N/A), the **payment code**, signer + authorized-contact info, and the **result zip(s)**.

**4. Sign.** The signer receives a **DocuSign** "Declaration of Conformance" email; complete the e-signature. The signed `OpenID-Certification-of-Conformance.pdf` must reference the Terms & Conditions, carry a sensible suite version + profile name, include a software version number, and be **signed by the owner of the implementation** (QAuth Labs — not a third party).

**5. Review + publication.** The request enters the OIDF queue; on approval the entry is published to `https://openid.net/developers/certified/`, after which you may display the **"OpenID Certified"** mark.

---

## Additional profile — Back-Channel OP (#624)

QAuth sends OpenID Connect Back-Channel Logout 1.0 logout tokens, so the **Back-Channel OP** logout profile can be run after Basic OP. It builds on RP-initiated logout (#675): the suite signs in, asks `end_session_endpoint` to log out, and waits for a logout token at the `backchannel_logout_uri` its client registered. The requirement rows the run settles are in [`docs/conformance/requirements/oidc-backchannel-1_0.json`](conformance/requirements/oidc-backchannel-1_0.json).

**Plan.** "Test an OpenID Provider" → the back-channel logout certification plan, certificationProfileName **"Back-Channel OP"**. **[RE-CHECK AT RUN TIME]** the exact plan id and label, and whether the suite asks for the RP-initiated logout profile to run with it. Use the same variants as Basic OP (Step 5), `server_metadata` = **discovery**.

**Before the run:**

1. **Discovery lists the profile.** `curl -s "$ISSUER/.well-known/openid-configuration" | jq '{end_session_endpoint, backchannel_logout_supported, backchannel_logout_session_supported}'` shows the endpoint and `true` twice.
2. **A delivery role runs.** Logout tokens leave through the `delivery` role (ADR-019 Decision 8): a single process runs it by default; a split deployment needs a process with `delivery` (and `signer`, or a signer it reaches). The role picks a new token up within its poll interval, about a second.
3. **The suite's receiver is public.** A URI the client registers must resolve only to public addresses, so the hosted suite works and a self-hosted one on `localhost.emobix.co.uk` (127.0.0.1) is refused at registration, as the profile intends. For a pre-flight run against a self-hosted suite, use a static client whose `backchannel_logout_uri` the seed manifest sets, with the suite's host in the egress allowlist (`EGRESS_ALLOWLIST_PATH`): only a URI an admin sets may use the allowlist.
4. **The client.** With `dynamic_client` the suite registers `backchannel_logout_uri` itself. With `static_client`, set `backchannel_logout_uri` (and `backchannel_logout_session_required` if the plan asks for `sid`) on the client in the seed manifest.

**Expected outcomes:**

- [ ] **One logout token per client and session**, POSTed as `logout_token`, verifiable at the realm's `jwks_uri`, with `typ: logout+jwt`, `iss`, `aud`, `iat`, `exp` (two minutes), `jti`, `events`, `sub`, `sid` and no `nonce`.
- [ ] **The token's key.** Logout tokens are signed with the key and algorithm of the ID tokens, as Back-Channel Logout 1.0 §2.4 says (ADR-019 Decision 9, amended 2026-11-04): RS256 on the realm Step 1 sets up with an RS256 token key. A logout token names the same `kid` as the session's ID token.
- [ ] **Retries.** A receiver that answers `5xx` gets the same `jti` again on the delivery schedule (`EVENT_DELIVERY_RETRY_INITIAL_DELAY`, `EVENT_DELIVERY_RETRY_MAX_DELAY`); any other non-`2xx` answer is final. The sign-out itself never waits for the receiver.

## Appendix — Basic-plan modules mapped to QAuth behaviour

| Suite module (Basic OP)                                  | QAuth behaviour                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Where                                                               | Expected    |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ----------- |
| Discovery / `.well-known/openid-configuration`           | Emits `issuer`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `registration_endpoint`, `jwks_uri`, `response_types_supported:['code']`, `grant_types_supported`, `code_challenge_methods_supported:['S256']`, `token_endpoint_auth_methods_supported:['client_secret_basic','client_secret_post','none']`, `scopes_supported`, `subject_types_supported:['public']`, `id_token_signing_alg_values_supported`, `claims_supported`, `resource_indicators_supported`, `authorization_response_iss_parameter_supported` | `discovery.ts:172-342`                                              | PASS        |
| JWKS fetch                                               | Ed25519 (OKP) + RSA (RS256) keys, distinct kids                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `signer.getJwks` (`in-process-signer.ts`)                           | PASS        |
| Authorization code flow (`response_type=code`)           | Redirect exact-match, PKCE S256 mandatory                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `authorize.ts:169`; `oauth.ts:37`                                   | PASS        |
| Client auth `client_secret_basic` / `client_secret_post` | Method inferred from presentation, not enforced vs registration                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `client-auth.ts:109-137, 144-161`                                   | PASS (both) |
| `id_token` RS256 signature + `iss/aud/sub/exp/iat/nonce` | RS256 when the realm has an RS256 key                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `signIdToken` (`fastify-plugin-jwt.ts`)                             | PASS        |
| `nonce` echoed in ID token                               | Passed through to `signIdToken`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `token.ts:490-500`                                                  | PASS        |
| `max_age` / `auth_time`                                  | `auth_time` emitted (epoch seconds) when `max_age` is requested                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | #310 (in `main`)                                                    | PASS        |
| `prompt=none`, unauthenticated                           | `error=login_required` on the `redirect_uri`; no login UI (#318)                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `authorize.ts:284-292`                                              | PASS        |
| UserInfo (`GET`/`POST`)                                  | Plain JSON; `email`/`email_verified` only when a verified email exists (#229)                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `discovery.ts:338-340`                                              | PASS        |
| Authorization-code reuse rejected                        | Single-use, atomic `markUsed`; reuse → `invalid_grant`, and a valid reuse revokes the refresh family and the access tokens the first exchange issued (#627)                                                                                                                                                                                                                                                                                                                                                                            | `rejectCodeReplay` in `token.ts`; `code-replay.integration.test.ts` | PASS        |
| `scope=address` / `scope=phone`                          | Unsupported; silently dropped                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `discovery.ts:29-34`; `authorize.ts:409`                            | SKIP/WARN   |
| `request` / `request_uri` object modules                 | Silently stripped; not rejected. Both flags now advertised `false` (#286)                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `oauth.ts:28-56`; `discovery.ts:257-269`                            | SKIP/PASS   |
| `claims` request parameter                               | Silently stripped; `claims_parameter_supported` defaults false                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `oauth.ts:28-56`; `discovery.ts:314-342`                            | SKIP        |
| Config OP (discovery-only)                               | Same discovery doc; `jwks_uri` resolves                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `discovery.ts:172-342`                                              | PASS        |

---

## Re-verify at run time (suite version drift)

The conformance suite evolves and the plan freezes its module list at creation; OIDF reviewers require the plan version be "close enough" to the current release. **Create and run the publishable plan on the current hosted release shortly before submitting** (`https://gitlab.com/openid/conformance-suite/-/releases`). Re-confirm each item below in the live UI, because only a live run settles them:

- **Config OP plan label** — confirm the exact dropdown name (`oidcc-config-certification-test-plan`).
- **`client_auth_type` handling** — one plan covering both `client_secret_basic` + `client_secret_post`, or two runs (and two packages)?
- **DCR ↔ confidential clients** — re-verify `/oauth/register` returns a `client_secret` for `client_secret_basic`/`client_secret_post` on the deployed build; fall back to static clients if not.
- **Export button label** — "Publish for certification" vs "Certification Package".
- **Submission / DocuSign flow + fee and membership amounts** — form fields and 2026 dues change periodically.
- **Residual pass/warn items** — `address`/`phone` (skip/warn), `claims` parameter (`claims_parameter_supported=false`), request-object modules (must land pass or `request_not_supported`, not fail), and auth-code-reuse revocation, which covers the refresh family but not the access tokens already issued (JWTs, valid until they expire; #627).

Primary sources: OIDF OP testing instructions (`openid.net/certification/connect_op_testing/`), certification instructions (`.../instructions/`), how-to-certify / how-to-submit, fee schedule (`.../certification/fees/`), open-source project certification policy, about-the-suite, the conformance-suite repo + wiki (`gitlab.com/openid/conformance-suite/` — `Certification-Check-List.md`, `Developers/Build-&-Run.md`, `Design/Configuration.md`, `Authlete-Example-Configuration.md`), and the certified-OP list (`openid.net/developers/certified/`).
