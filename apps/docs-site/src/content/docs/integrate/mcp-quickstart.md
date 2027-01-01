---
title: MCP Quickstart
description: Wire QAuth as the OAuth 2.1 authorization server for an MCP resource server, end to end.
sidebar:
  order: 1
lastVerified: '2026-12-15'
---

This guide takes you from nothing to a **working MCP authorization handshake** on
your machine:

1. Run **QAuth** — the OAuth 2.1 authorization server (AS).
2. Run a **guarded MCP resource server** — the bundled `memory-mcp` example,
   protected by [`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md).
3. Obtain a valid, **audience-bound** access token and call the protected resource.

By the end you will have reproduced the flow from
[ADR-007](/reference/records/adr/007-mcp-first-positioning/): an MCP client, given only a server
URL, discovers the authorization server, registers, runs `authorization_code` +
PKCE, and calls the resource with a token QAuth minted and `resource-guard` validated.

```
  ┌──────────────┐        ┌───────────────────────┐        ┌─────────────────────┐
  │  MCP client  │        │  MCP resource server  │        │  QAuth  (AS)        │
  │ (Claude Code,│        │  memory-mcp +         │        │  :3000              │
  │  curl, …)    │        │  resource-guard :8088 │        │                     │
  └──────┬───────┘        └───────────┬───────────┘        └──────────┬──────────┘
         │  GET /mcp/memory (no token)│                               │
         │ ──────────────────────────▶│                               │
         │  401 WWW-Authenticate:     │                               │
         │  Bearer resource_metadata= │                               │
         │ ◀──────────────────────────│                               │
         │  GET /.well-known/oauth-protected-resource                 │
         │ ──────────────────────────▶│                               │
         │  { authorization_servers: ["http://localhost:3000"], … }   │
         │ ◀──────────────────────────│                               │
         │  discover AS, register, authorization_code + PKCE          │
         │ ───────────────────────────────────────────────────────-─▶│
         │  access_token (aud = http://localhost:8088, scope mcp:read)│
         │ ◀───────────────────────────────────────────────────────-─│
         │  GET /mcp/memory   Authorization: Bearer <token>           │
         │ ──────────────────────────▶│  (resource-guard checks sig,  │
         │  200 ✅                     │   iss, aud, scope)            │
         │ ◀──────────────────────────│                               │
```

> **Scope of the bundled example.** `memory-mcp` is a minimal Fastify server that
> demonstrates the **authorization** half — the 401 challenge, Protected Resource
> Metadata, and token validation. It exposes plain HTTP routes (`/mcp/memory`)
> rather than the full MCP JSON-RPC transport, so you verify it with `curl`. To
> drive it from a real MCP client, wrap your own MCP server with `resource-guard` the
> same way (see [Step 3](#step-3--connect-an-mcp-client)); the OAuth handshake is
> identical.

---

## Prerequisites

- **Docker** 23.0+ and **Docker Compose** 2.0+ (BuildKit on by default)
- **OpenSSL** (to generate the key-encryption key)
- **Node.js 20+** with `pnpm` and `tsx` (to run the example resource server)
- `curl` and `jq` for the walkthrough

---

## Step 1 — Run QAuth (the authorization server)

QAuth generates its signing keys at the first boot: a P-384 key, with an
ML-DSA-87 and an SLH-DSA-SHA2-128f key beside it, as hybrid signing is on by
default. Its access tokens are ES384, with their post-quantum signatures
beside them.

```bash
git clone https://github.com/qauth-labs/qauth.git
cd qauth

# Create your .env from the example
cp .env.docker.example .env

# The database's and Redis's passwords, one each
openssl rand -hex 24
openssl rand -hex 24

# The key-encryption key, which wraps the stored keys
openssl rand -base64 32
```

Edit `.env` and set the two passwords, the KEK (the last output above; keep a
copy with your backups) and the issuer:

```dotenv
DB_PASSWORD=...output of openssl rand -hex 24...
REDIS_PASSWORD=...another one...

KEK=...output of openssl rand -base64 32...

JWT_ISSUER=http://localhost:3000
```

Start the stack (the auth server, its sign-in pages, PostgreSQL 18, Redis 7 and
the migrations) and verify:

```bash
docker compose up -d
curl -s http://localhost:3000/ready | jq
```

```json
{
  "status": "ok",
  "roles": ["web", "api", "admin", "signer", "delivery"],
  "checks": {
    "database": { "status": "ok" },
    "redis": { "status": "ok" },
    "kek": { "status": "ok" },
    "outbox": { "status": "ok" }
  }
}
```

Confirm the discovery document advertises the endpoints an MCP client needs:

```bash
curl -s http://localhost:3000/.well-known/oauth-authorization-server | jq
```

```jsonc
{
  "issuer": "http://localhost:3000",
  "authorization_endpoint": "http://localhost:3000/oauth/authorize",
  "token_endpoint": "http://localhost:3000/oauth/token",
  "registration_endpoint": "http://localhost:3000/oauth/register",
  "jwks_uri": "http://localhost:3000/.well-known/jwks.json",
  "code_challenge_methods_supported": ["S256"],
  "resource_indicators_supported": true,
  "authorization_response_iss_parameter_supported": true, // RFC 9207 `iss` always emitted
  "client_id_metadata_document_supported": true, // CIMD on by default
}
```

> Interactive API docs (Swagger UI) are served at `http://localhost:3000/docs`.
> See the [Docker guide](/operate/docker/) for development mode, CIMD settings, and
> production considerations.

### Register the MCP server's scopes

Tell QAuth which scopes the MCP server defines, so that any MCP client your
users bring can be granted them. Register the server's protected resource in
the realm with the seed manifest's `resources` section: its canonical URL, its
scopes with the words the consent screen shows, and `"any_client"`, so that
every client may ask for them, one identified by a Client ID Metadata Document
(CIMD) or registered dynamically included:

```bash
# The auth-server creates the default realm ("master", from
# DEFAULT_REALM_NAME) when it boots, so the stack above already has it.
cat > /tmp/mcp-resource.json <<'JSON'
{
  "realm": "master",
  "resources": [
    {
      "resource": "http://localhost:8088",
      "scopes": [
        { "scope": "mcp:read", "text": { "en": "Read your memory store" } },
        { "scope": "mcp:write", "text": { "en": "Change your memory store" } }
      ],
      "clients": "any_client"
    }
  ]
}
JSON

DATABASE_URL="postgresql://qauth:${DB_PASSWORD}@localhost:5432/qauth" \
  pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=/tmp/mcp-resource.json
# → Protected resources in realm "master":
#     http://localhost:8088: created
#       scope added: mcp:read
#       scope added: mcp:write
#       open to: any client
```

A registered resource's scopes are granted only for that resource: a client
gets `mcp:write` when its authorization request names
`resource=http://localhost:8088`, after the user consents, whatever scopes the
client registered with, and never for another resource or without one. So a
token's `aud` and its MCP scopes always agree. See
[Registering a protected resource's scopes](/operate/docker/#registering-a-protected-resources-scopes)
for every rule, the consent texts in other languages included.

---

## Step 2 — Run a guarded MCP resource server

The repo ships a runnable example — a tiny in-memory store protected by
`resource-guard` in local-JWT validation mode (it verifies tokens against QAuth's
JWKS, no per-request call to the AS).

```bash
cd libs/sdk/resource-guard

QAUTH_ISSUER=http://localhost:3000 \
MCP_RESOURCE=http://localhost:8088 \
npx tsx examples/memory-mcp/server.ts
```

`MCP_RESOURCE` is this server's canonical URL — the `aud` value every accepted
token must carry (RFC 8707). In a separate shell, confirm the two unauthenticated
behaviours an MCP client relies on:

```bash
# Protected Resource Metadata (RFC 9728) — points clients at the AS:
curl -s http://localhost:8088/.well-known/oauth-protected-resource | jq
# → { "resource": "http://localhost:8088",
#     "authorization_servers": ["http://localhost:3000"], … }

# A protected call with no token → 401 + the Bearer challenge:
curl -i http://localhost:8088/mcp/memory
# → HTTP/1.1 401 Unauthorized
#   WWW-Authenticate: Bearer scope="mcp:read", resource_metadata="http://localhost:8088/.well-known/oauth-protected-resource"
```

This is the trigger that starts the whole handshake: a 401 with a pointer to the
metadata document and the scopes the operation needs, so a client can authorize
in one round instead of guessing.

---

## Step 3 — Connect an MCP client

### Option A — A real MCP client (e.g. Claude Code)

Wrap your **actual** MCP server with `resource-guard` exactly as the example does
(register the plugin, guard routes with `app.requireBearer` /
`app.requireScopes(...)`), then add it to your MCP client as an HTTP server:

```bash
# Exact syntax varies by client/version — check `claude mcp add --help`.
claude mcp add --transport http memory http://localhost:8088/mcp
```

On first use the client will:

1. call the server, get the **401** + `WWW-Authenticate` challenge,
2. fetch **Protected Resource Metadata** and discover QAuth,
3. **obtain a `client_id`** — via Client ID Metadata Documents (CIMD), or via
   Dynamic Client Registration if it does not support CIMD
   (see [below](#client-registration-cimd-vs-dcr)),
4. run **`authorization_code` + PKCE**, opening a browser for **login + consent**
   at QAuth (you sign in and approve the `mcp:read` / `mcp:write` scopes),
5. retry the call with the issued token — `resource-guard` validates it and returns `200`.

When a later tool call needs a scope the token lacks, the server answers
`403 insufficient_scope` with the scopes the call needs. The client authorizes
again with them (MCP 2026-07-28, Scope Challenge Handling), the user consents to
the new one, and the new token carries it, because the scope belongs to the
resource you registered above, not to the client's own list. This loop, from
the first `401` to the call that succeeds, is held by QAuth's end-to-end test
`apps/auth-server/src/app/mcp-quickstart.integration.test.ts`.

Because the client passes the resource URL as the RFC 8707 `resource` parameter,
the token's `aud` is bound to `http://localhost:8088` and is useless at any other
resource server.

A native client whose callback scheme has no period, such as the Cursor desktop
app (`cursor://anysphere.cursor-mcp/oauth/callback`), needs that scheme listed:
set `REDIRECT_URI_CUSTOM_SCHEMES=cursor` in `.env`. It is empty by default, and
PKCE is what protects the code at any custom scheme; see
[Redirect URI schemes for native apps](/operate/docker/#redirect-uri-schemes-for-native-apps).

### Option B — Verify the handshake with curl (no browser)

To prove the token half end-to-end without an interactive client, mint a
**`client_credentials`** (machine) token. This needs a client whose `scopes` and
`audience` are set explicitly, which the seed script provisions.

```bash
# The seed script targets an existing realm. The auth-server creates the
# default realm ("master", from DEFAULT_REALM_NAME) when it boots, so the stack
# from Step 1 already has it.
# Provision a machine client bound to the example's resource URL:
cat > /tmp/mcp-demo-clients.json <<'JSON'
{
  "realm": "master",
  "clients": [
    {
      "client_id": "memory-mcp-demo",
      "name": "memory-mcp demo (client_credentials)",
      "grant_types": ["client_credentials"],
      "scopes": ["mcp:read", "mcp:write"],
      "audience": ["http://localhost:8088"],
      "token_endpoint_auth_method": "client_secret_basic"
    }
  ]
}
JSON

# Seed it (writes the generated client_secret to a file only you can read, and names the file):
DATABASE_URL="postgresql://qauth:${DB_PASSWORD}@localhost:5432/qauth" \
  pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=/tmp/mcp-demo-clients.json
```

Exchange the credentials for an audience-bound token, then call the resource:

```bash
CLIENT_ID=memory-mcp-demo
CLIENT_SECRET=<the secret in that file>

ACCESS_TOKEN=$(curl -s -X POST http://localhost:3000/oauth/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials' \
  -d 'scope=mcp:read' \
  -d 'resource=http://localhost:8088' | jq -r .access_token)

# Call the protected resource — resource-guard verifies signature, issuer, aud, scope:
curl -s http://localhost:8088/mcp/memory \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq
# → { "subject": "memory-mcp-demo", "client": "memory-mcp-demo", "items": {} }  ✅
```

A token carrying only `mcp:read` against the write route returns a **step-up**
challenge — exactly what drives incremental consent in a real client:

```bash
curl -i -X PUT http://localhost:8088/mcp/memory/greeting \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"value":"hi"}'
# → HTTP/1.1 403 Forbidden
#   WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:read mcp:write",
#                     resource_metadata="http://localhost:8088/.well-known/oauth-protected-resource"
```

(Request `scope=mcp:read mcp:write` at the token endpoint to get a token that
satisfies both routes.)

---

## Client registration: CIMD vs DCR

QAuth supports two ways for an MCP client to obtain a `client_id`. Both are
advertised in discovery, but they are not co-equal: MCP Authorization
2026-07-28 says authorization servers and clients **SHOULD** support CIMD, and
**deprecates** RFC 7591 Dynamic Client Registration — retained only for
backwards compatibility with parties that do not support CIMD. QAuth keeps DCR
working (it is what makes the local walkthrough above practical), but prefer
CIMD for anything you deploy.

| Mechanism                                                                          | When QAuth uses it                                                | Best for                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CIMD** — Client ID Metadata Documents (MCP 2026-07-28, **preferred**)            | `client_id` is an **HTTPS URL** resolving to a metadata document  | Production clients with a stable, public metadata URL. A row IS persisted, but idempotently — keyed by the (validated) URL, so re-resolving updates one row instead of creating new ones; there is no record to spam. It is not manageable from the developer portal, by design ([ADR-012](/reference/records/adr/012-dynamic-client-ownership/)): edit the metadata document instead. |
| **DCR** — Dynamic Client Registration (RFC 7591, **deprecated** by MCP 2026-07-28) | `POST /oauth/register`, **open mode** (no `initial_access_token`) | Local development and clients without a public URL. The scopes a client registers with are **capped to the realm allowlist** (`DEFAULT_DYNAMIC_REGISTRATION_SCOPES`); the scopes of a [registered resource](#register-the-mcp-servers-scopes) need no entry there, and a client gets them for that resource whatever it registered with.                                               |

- **CIMD** is on by default: `CIMD_ENABLED=true` seeds it on for each new
  realm, and from then on the realm's own `registration.cimd` policy decides
  ([Changing a realm's CIMD policy](/operate/docker/#changing-a-realms-cimd-policy)).
  It requires the client's
  `client_id` URL to be fetchable over HTTPS; the AS validates it (URL ==
  `client_id`, redirect-URI checks, SSRF guards, size/TTL limits). A document
  may declare portless loopback redirects such as `http://127.0.0.1/callback`
  (Claude Code does); the client's ephemeral port is accepted at authorization
  time ([Redirect URI matching](/integrate/oauth-flow/#redirect-uri-matching)).
  Its `redirect_uris` get the check DCR applies, and like DCR QAuth refuses the
  whole document if one of them fails it (for example an `http://` URI on a
  host that is not loopback, or one with a fragment): the client does not
  resolve, so every request for it gets `invalid_client`. A CIMD client starts
  with no scopes of its own: it gets a [registered resource's](#register-the-mcp-servers-scopes)
  scopes for that resource, and any other scope only by the operator's grant in
  the seed manifest's `cimd_clients` section
  ([Granting scopes to a CIMD client](/operate/docker/#granting-scopes-to-a-cimd-client)).
  A document may declare `client_credentials` too, but that grant issues the
  client no token until its entry lists, in `client_credentials_scopes`, the
  scopes it may get without a user.
  For purely local testing over `http://localhost`, CIMD is impractical — use DCR.
  MCP 2026-07-28 still cites `draft-ietf-oauth-client-id-metadata-document-00`;
  QAuth implements the newest revision, **-03** (2 November 2026), which a
  client should follow too:
  - **Client authentication.** A document names the methods its client can use
    in `token_endpoint_auth_methods_supported`, or one in
    `token_endpoint_auth_method`; when it has both, the second must be one of
    the first. QAuth picks `private_key_jwt` when the document offers it, and
    the document must then publish `jwks` or `jwks_uri`. Otherwise the client
    is public (`none`), as is a client whose document has neither property.
    A document that offers only methods QAuth does not support (any
    `client_secret_*` method, `tls_client_auth`), or `private_key_jwt` without
    keys, is refused. At the token endpoint a `private_key_jwt` client must
    send its assertion, and a public client must send no client
    authentication at all: either mistake is `invalid_client`. Set `typ` to
    `client-authentication+jwt` in the assertion (RFC 10070); one with no `typ`
    or `JWT` is still accepted, one typed as another kind of JWT is not.
  - **The `client_id` URL.** It must be exactly the URL the document is served
    at, already normalised: QAuth compares it as a string and never normalises
    it, so it refuses one with an upper-case host, the default port `:443`, a
    `.` or `..` segment, userinfo or a `#`. A `client_id` equal to the realm's
    issuer, or to a protected resource registered in the realm, is refused.
  - **When the document cannot be fetched.** A timeout, a network error, an
    egress client too busy to make the call, a `429` or a `5xx` is a failure
    that may pass: QAuth keeps using the last
    valid copy it fetched, for up to `CIMD_CACHE_MAX_TTL` past that copy's
    cache lifetime, and with none `/oauth/authorize` and `/oauth/token`
    answer `503` with `Retry-After`. Any other failure (a `404`, a redirect,
    a document that is malformed or refused) refuses the client:
    `invalid_client`, which `/oauth/authorize` answers on its own response,
    never by redirect to the client. A document whose `client_id` no longer
    names its own URL also revokes the client's refresh tokens.
- **Check a document before an MCP client sends its URL.** The developer
  portal's **Validate CIMD** page (`/cimd`) takes the URL and shows what the
  realm would make of it: the verdict authorization would reach (accepted,
  refused, or unavailable while the document cannot be read) and every
  finding, grouped into errors, warnings and notes, each with how to fix it.
  It runs the rules above and the realm's policy, fetches the document as
  authorization does, never from an address that is not public, and shows no
  part of it; nothing is stored. The developer API's
  [`developer.cimd.validate`](/integrate/api-reference/) answers the same to
  a signed-in developer, and
  [`qauth cimd validate <url>`](/operate/realm-file/#check-a-client-metadata-document)
  prints it in a terminal or a CI job, with exit code 1 on an error.
- **DCR** open mode is rate-limited per IP (30 requests per 60-second window by
  default — `REGISTER_CLIENT_RATE_LIMIT` / `REGISTER_CLIENT_RATE_WINDOW`).
  Tighten or gate it for any internet-facing deployment. See
  [ADR-007 §1](/reference/records/adr/007-mcp-first-positioning/) and the
  [Docker guide CIMD section](/operate/docker/#client-id-metadata-documents-cimd).

---

## How tokens stay scoped to one resource

The no-passthrough guarantee rests on **audience binding** (RFC 8707):

- The client sends `resource=<MCP server URL>` on authorize/token requests.
- QAuth mints the access token with `aud` set to that resource and refuses to
  widen it on refresh.
- `resource-guard` rejects any token whose `aud` does not include its own `resource`,
  and never forwards the inbound token upstream.

A token minted for resource A therefore cannot be replayed against resource B,
even if both trust the same QAuth instance.

By default (`dpop: 'off'`) `resource-guard` also refuses a sender-constrained
token, one bound to a key by `cnf`, such as the DPoP-bound tokens QAuth issues
with `DPOP_ENABLED=true`, and the `DPoP` authorization scheme. Set `dpop:
'accept'` to take DPoP-bound tokens beside bearer ones, or `dpop: 'required'` to
take only them (#667): the client sends `Authorization: DPoP <token>` and a
fresh proof of its key in the `DPoP` header, and the guard verifies the proof
and refuses a bound token sent as `Bearer`. The tokens of a client marked
`dpop_bound_access_tokens`, a token exchanged from a DPoP-bound subject token,
and an access token issued for a `cnf`-bound ID-JAG are always bound, so a
resource that takes them needs `dpop` on. So are the tokens of an agent type
while the Authority Tree is on, unless the operator
[listed the resource](/integrate/agent-authorization/#a-token-for-a-resource-that-takes-only-bearer). A certificate-bound token is refused
in every mode.

A delegated token, one an agent obtained by token exchange on someone's
behalf, names its actors in `act`. The guard hands them to the route as
`tokenClaims.actors`, the current actor first; it refuses a chain deeper than
`maxActDepth` (4 by default, the most QAuth mints), and every token with `act`
when `allowDelegation` is `false`. While the Authority Tree is on, that is also
the token an agent got from a person's approval, which
[names the agent itself](/integrate/agent-authorization/#the-act-claim-shape).

---

## Troubleshooting

| Symptom                           | Likely cause / fix                                                                                                                                                                                                            |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `401` even with a token           | Token `aud` ≠ the server's `MCP_RESOURCE`. Ensure the `resource` you requested matches `MCP_RESOURCE` exactly.                                                                                                                |
| `invalid_scope` at `/oauth/token` | The machine client's `scopes` don't include the requested scope. Re-check the seeded client's `scopes`.                                                                                                                       |
| Token without `mcp:write`         | The authorization request named no `resource`, or another one than the registered `http://localhost:8088`, or the resource was not registered. Re-check [Register the MCP server's scopes](#register-the-mcp-servers-scopes). |
| `unsupported scheme: cursor:`     | The client calls back on a scheme without a period. List it in `REDIRECT_URI_CUSTOM_SCHEMES` (here `cursor`); see [Redirect URI schemes for native apps](/operate/docker/#redirect-uri-schemes-for-native-apps).              |
| Seed script: realm not found      | The auth-server has not booted against this database yet, or the manifest's `realm` is not `DEFAULT_REALM_NAME`. Start the stack (Step 1) and check its log for the `default realm ready` line.                               |
| `resource-guard` can't fetch JWKS | `QAUTH_ISSUER` must be reachable from the resource server and serve `/.well-known/jwks.json`.                                                                                                                                 |
| Port already in use               | Override `PORT` for the example, or remap `3000`/`5432`/`6379` in `docker-compose.yml`.                                                                                                                                       |

---

## Next steps

- [OAuth 2.1 Flow](/integrate/oauth-flow/) — the `authorization_code` + PKCE flow in
  detail, with copy-paste `curl` for every step (build your own client).
- [Hosted UI](/integrate/hosted-ui/) — the login, consent, and resume screens an
  end user actually sees during that flow.
- [Agent Authorization](/integrate/agent-authorization/) — when an **AI agent** acts on
  behalf of a user: the `is_agent` client type, RFC 8693 token-exchange
  delegation, agent scope modes, and step-up before dangerous operations.
- [resource-guard](/sdks/resource-guard/) — the SDK guide: guarding any API, DPoP-bound tokens,
  delegated tokens and the JWKS rule; the package's
  [README](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md) has
  every option, `introspection` mode and the framework-agnostic core.
- [SDKs](/sdks/) — which package to use for a server-side app, a backend for frontend or a CI job.
- [ADR-007: MCP-First Positioning](/reference/records/adr/007-mcp-first-positioning/) — why this
  is QAuth's near-term product identity.
- [Docker guide](/operate/docker/) — development mode, CIMD configuration, production.
