# @qauth-labs/admin

A typed client of the **[QAuth](../../../README.md)** Admin API, for scripts,
CI jobs and tools that manage realms, clients, users and keys as a service
account.

- **Every operation, typed**: one function per operation of the admin API,
  grouped by its id (`admin.realms.imports.apply`), with the request and the
  answer typed from the API's OpenAPI document. The types are generated,
  never written by hand.
- **Service accounts**: `private_key_jwt` with the account's own key, or a CI
  platform's workload token exchanged for an admin token (RFC 8693), so a CI
  job stores no secret.
- **DPoP** (RFC 9449): every token is bound to a key the client holds, in
  memory and not extractable, and every request carries a fresh proof.
- **Human approvals**: a security operation the API holds for a human answers
  `pendingApproval` with the approval it filed; `waitForApproval` waits for a
  human to approve it, and `retry()` sends it once more.
- **Cursor pagination** with `pages` and `paginate`.
- **Typed errors** that carry the API's error code and the trace id under
  which the server logged the request, and never a token, a proof or a key.

It depends on `jose` alone, and runs on Node.js 22 or later, or anywhere with
`fetch` and WebCrypto.

## Install

```sh
npm install @qauth-labs/admin
```

## Versions

The package carries QAuth's version: `@qauth-labs/admin@0.3.1` is the client
of the admin API that QAuth 0.3.1 serves. `ADMIN_API_VERSION` names that API's
version, the segment of its paths (`/admin/v1-rc.0`).

The API's rules are the client's. Within one API version, an operation is
only ever added: a new operation is a minor release of the package. An
operation is removed only after the API deprecated it for its deprecation
window, at least 12 months, and only in a new API version; a deprecated
operation's function is marked `@deprecated`. Until QAuth 1.0.0 the API's
version is a release candidate (`v1-rc.N`), and a breaking change raises the
`rc` number.

## Use

```ts
import { readFile } from 'node:fs/promises';

import { createAdminClient } from '@qauth-labs/admin';

const admin = createAdminClient({
  // The admin listener, as the server's ADMIN_API_BASE_URL names it.
  baseUrl: 'https://admin.auth.example.com',
  auth: {
    method: 'private_key_jwt',
    // The operator realm's issuer, exactly as its discovery document names it.
    issuer: 'https://auth.example.com',
    clientId: 'svc-realm-sync',
    privateKey: JSON.parse(await readFile('svc-realm-sync.jwk', 'utf8')),
    scopes: ['qauth:admin:read'],
  },
});

const { data } = await admin.realms.list({
  path: { realmId: operatorRealmId },
  query: { limit: 50 },
});
for (const realm of data.items) console.log(realm.id, realm.name);
```

Each function takes the request, `{ path, query, headers, body }` as the
operation needs, and an optional `{ signal }`. It resolves to
`{ kind: 'done', status, data, etag }`: `data` is the answer's body as the API
types it, and `etag` the `ETag` an update names in its `If-Match` header.
`admin.call('realms.list', request)` calls an operation by its id.

Ask for the scopes the job needs and no more. The token carries those the
service account's grants allow.

## Service accounts

A service account lives in the operator realm and has no password. It signs
in one of two ways ([Service accounts](https://docs.qauth.dev/operate/service-accounts/)):

- **`private_key_jwt`**: a `client_credentials` request authenticated by an
  assertion its private key signs, with a fresh `jti` and a minute of life.
  `privateKey` is a private JWK or a WebCrypto `CryptoKey`; `algorithm` is the
  JWK's `alg` unless given. `none` and HMAC algorithms are refused.
- **A workload token** (RFC 8693): a CI platform's OpenID Connect token,
  exchanged for the admin token of the service account the operator realm
  maps it to ([CI token exchange](https://docs.qauth.dev/operate/ci-token-exchange/)).
  A workload token is exchanged once: give a function that gets a fresh one,
  and the client calls it each time its admin token is due.

```ts
const admin = createAdminClient({
  baseUrl: 'https://admin.auth.example.com',
  auth: {
    method: 'workload_token',
    issuer: 'https://auth.example.com',
    workloadToken: () => getWorkloadTokenFromTheCiPlatform(),
    scopes: ['qauth:admin:read', 'qauth:admin:write'],
  },
});
```

The client discovers the token endpoint from
`<issuer>/.well-known/openid-configuration`, whose `issuer` must equal the
configured one. It keeps the admin token until shortly before it expires, and
concurrent calls share one token request. An admin token lives 15 minutes at
most and comes with no refresh token.

## A signed-in admin's token

A backend-for-frontend that signs a person in, such as the admin console,
already holds their admin token: bound to a DPoP key it keeps beside the
session, with the session's own refresh. It passes the token, or a function
that answers the current one, and the key it is bound to:

```ts
const admin = createAdminClient({
  baseUrl: 'https://admin.auth.example.com',
  auth: { method: 'access_token', accessToken: () => session.getAccessToken() },
  dpopKey: await importDpopKey(sessionDpopPrivateJwk),
});
```

The client then asks no token endpoint. It asks the function before each
request, and once more when the API answers that the token expired; it sends
each request with a proof of `dpopKey`, which this method requires. Approvals,
pagination and errors work as for a service account, and the person approves
at the approval URL themselves.

## DPoP

The admin API takes DPoP-bound tokens only. The client makes a P-256 key when
it first needs one, in memory and not extractable, binds each admin token to
it, and sends a fresh proof with each request: `htm`, `htu` (the base URL and
the operation's path), `iat`, a random `jti`, and `ath`, the token's hash.
When a server asks for a nonce, the request is sent once more with it.

To use a key of your own, such as one a job keeps for the length of a run,
pass `dpopKey`: one `generateDpopKey('ES256' | 'EdDSA')` made, or
`importDpopKey(privateJwk)`. A key's private half is never readable from it.
`dpopProof(key, { method, url, accessToken, nonce })` builds a proof alone.

## Security operations need a human

An operation of the security class (creating a realm, deleting a client,
applying a realm file that changes a credential path, …) runs only with a
human admin's approval; a service account never approves. When the API holds
the call for one, the client files an approval for exactly that request, and
the call resolves to a pending approval instead of `done`:

```ts
const outcome = await admin.realms.imports.apply(
  {
    path: { realmId },
    headers: { 'if-match': `"${plan.digest}"` },
    body: { mode: 'apply', planDigest: plan.digest, file },
  },
  { reason: 'CI applies realms/acme.json' }
);
if (outcome.kind === 'pendingApproval') {
  console.log(`approve it at ${outcome.approval.approvalUrl}`);
  await admin.waitForApproval(outcome.approval.id, {
    realmId,
    timeoutMs: 5 * 60_000,
  });
  const done = await outcome.retry();
}
```

- `reason` is filed with the approval; the approver reads it beside the
  change, as quoted text.
- `waitForApproval(id, { realmId, timeoutMs, intervalMs, signal })` reads the
  approval every 5 seconds until a human approves it, and resolves to it. It
  rejects with an `ApprovalError` whose `reason` is `timeout` when it is not
  approved within `timeoutMs` (5 minutes by default, as long as an approval
  lives): a read still running at that time is ended too. It rejects with
  `denied`, `cancelled`, `expired` or `consumed` when the approval closed.
- `retry()` sends the same request with the approval in `QAuth-Approval`. The
  operation runs once; an approval approves only the request it was filed
  for, and `retry()` rejects with `ApprovalError` `mismatch` when the approval
  is approved but the server finds it does not fit.
- To retry later, from another process, pass the approval's id:
  `admin.realms.imports.apply(request, { approval: id })`.

[`examples/ci-realm-import`](./examples/ci-realm-import/README.md) is a CI job
that applies a realm file and waits for the approval.

## Pagination

A list answers a page, `{ items, nextCursor }`. `pages` walks every page and
`paginate` every item, until `nextCursor` is `null`:

```ts
import { paginate } from '@qauth-labs/admin';

for await (const client of paginate(admin.clients.list, {
  path: { realmId },
  query: { limit: 200 },
})) {
  console.log(client.client_id, client.name);
}
```

A page before the last may hold fewer items than asked, or none, and still
name a cursor: the walk reads on.

`events.list` is a stream: its cursor is never `null`, so a walk over
`admin.events.list` stops at the first empty page. Keep the last cursor to
read on from it later. Pass the client's own `admin.events.list`: a function
that wraps it is walked as a list, until a `null` cursor that never comes.

## Errors

Every error the client makes is an `AdminError`:

| Error                     | When                                                                                                                                                                                                                                                                                      |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AdminConfigurationError` | The options cannot work: `code` is `invalid_config`, `unsupported_alg` or `insecure_url`. Thrown before anything is sent.                                                                                                                                                                 |
| `AdminTokenError`         | No admin token: discovery failed, the token endpoint refused (`error`, `errorDescription`), its answer was not a DPoP-bound token, a workload token given as a string was spent, or the function given for a workload token or an access token answered none, or none within `timeoutMs`. |
| `AdminApiError`           | The API refused a call: `status`, the problem's `code` (such as `forbidden`), `title`, `detail`, the fields at fault in `errors`, and `traceId`.                                                                                                                                          |
| `AdminResponseError`      | An answer the client cannot read: a redirect, which it never follows, a status the API does not declare, or a body that is not JSON.                                                                                                                                                      |
| `ApprovalError`           | An approval that lets the operation not run: `reason`, `approvalId`, `realmId`.                                                                                                                                                                                                           |

Three failures are not the client's own and pass through as they are: an
abort rejects with the signal's reason, as `fetch` does; a network failure
rejects with the error `fetch` gave; and a request the operation cannot take
(a missing path parameter, an approval for an operation that takes none)
throws a `TypeError` before anything is sent.

`traceId` is the id under which the server logged the request: quote it to an
operator. No error holds a token, a proof, an assertion, a workload token or
a key: text the client takes from a server is cleaned of the request's
credentials and of anything shaped like a JWT, and its control characters are
escaped. The client writes nothing to a log of its own.

Plain `http` is accepted for the base URL and the issuer on a loopback host
only. No request follows a redirect, since the token and the proof would go
with it, and each has a 30-second limit (`timeoutMs`).

## Configuration

| Option      | Default             | What it is                                                                            |
| ----------- | ------------------- | ------------------------------------------------------------------------------------- |
| `baseUrl`   | required            | The admin listener's URL, the server's `ADMIN_API_BASE_URL`.                          |
| `auth`      | required            | `private_key_jwt` or `workload_token`, with `issuer` and `scopes`; or `access_token`. |
| `dpopKey`   | a key of the client | The DPoP key every token is bound to; required with `access_token`.                   |
| `fetch`     | `globalThis.fetch`  | How requests are sent.                                                                |
| `timeoutMs` | `30000`             | The time limit of each request.                                                       |

## The generated client

`src/generated/` is written by `pnpm exec nx run admin:generate` from the
admin API's published document (`apps/docs-site/public/openapi-admin.json`)
and committed. The package's tests fail while it differs from what the
generator writes, so a change to the API shows here in the same pull request.
Do not edit it by hand.

## Test vectors

The SDK runs the shared, language-neutral vectors of
[`test-vectors/`](../../../test-vectors/SDKS.md): `client/private-key-jwt`, the
client assertion, and `client/dpop-proof`, the proof every request carries
(`vectors/claims.json`, `vectors/adapter.ts`).

## License

Apache-2.0
