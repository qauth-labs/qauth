---
title: admin
description: Manage realms from a script or a CI job with @qauth-labs/admin, as a service account.
sidebar:
  order: 3
lastVerified: '2026-12-15'
---

> **Package:** `@qauth-labs/admin`, at QAuth's version; it first ships in the release after
> 0.3.0-rc.0, and is not on npm before. **Stability:** stable from QAuth 1.0
> ([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §6); before 1.0 a minor release
> may change it. The [admin API](/reference/admin-api/) it calls is experimental today, and off
> unless `ADMIN_API_ENABLED` is on.

`@qauth-labs/admin` is a typed client of QAuth's admin API, for scripts, CI jobs and tools that
manage realms, clients, users and keys. Each operation of the API is one function, typed from the
API's OpenAPI document. It signs in as a service account, binds every token to a DPoP key, and
hands a security operation to a human for approval.

## A service account

A script signs in as a service account of the operator realm: a client with no password and no
user, which holds admin roles. It proves itself with a key pair (`private_key_jwt`), or with a CI
platform's workload token exchanged for an admin token, so the job stores no secret.

Make the key pair, and keep the private half where the job reads its secrets:

```ts
import { writeFile } from 'node:fs/promises';

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' },
  true,
  ['sign', 'verify']
);
const kid = crypto.randomUUID();
const jwk = {
  ...(await crypto.subtle.exportKey('jwk', privateKey)),
  kid,
  alg: 'ES256',
};
const pub = {
  ...(await crypto.subtle.exportKey('jwk', publicKey)),
  kid,
  alg: 'ES256',
  use: 'sig',
};
await writeFile('svc-drift-check.jwk', JSON.stringify(jwk), {
  mode: 0o600,
  flag: 'wx',
});
await writeFile('svc-drift-check.jwks.json', JSON.stringify({ keys: [pub] }));
```

Then an operator creates the account with the public half and the roles it needs. A job that only
reads holds `viewer`:

```sh
# The public half only; the private key never leaves the job's secrets.
docker compose cp svc-drift-check.jwks.json auth-server:/tmp/svc-drift-check.jwks.json
docker compose exec auth-server node service-accounts.js create --name svc-drift-check \
  --client-id svc-drift-check --jwks /tmp/svc-drift-check.jwks.json --grant viewer@master
```

[Service accounts](/operate/service-accounts/) has every option, and
[CI token exchange](/operate/ci-token-exchange/) the workload token.

## Call the API

```sh
npm install @qauth-labs/admin
```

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
    clientId: 'svc-drift-check',
    privateKey: JSON.parse(await readFile('svc-drift-check.jwk', 'utf8')),
    scopes: ['qauth:admin:read'],
  },
});

const { data } = await admin.clients.list({
  path: { realmId },
  query: { limit: 50 },
});
for (const client of data.items) console.log(client.client_id, client.name);
```

A call resolves to `{ kind: 'done', status, data, etag }`. Ask for the scopes the job needs and no
more: `qauth:admin:read` to read, `qauth:admin:write` to change, `qauth:admin:security` for a
security operation. The token carries only those the
account's roles allow, lives 15 minutes at most, and is bound to a key the client keeps in memory.

## A CI job

The [`admin-ci` example](https://github.com/qauth-labs/qauth/tree/main/examples/admin-ci) is a CI
job that checks a realm against a realm file committed to the repository. It asks the API for a
dry-run plan of importing the file, with prune on: a plan with no change means the realm matches.

```ts
const { data: plan } = await admin.realms.imports.plan({
  path: { realmId },
  body: { mode: 'dry-run', file, prune: true },
});
if (plan.changes.length > 0) {
  for (const change of plan.changes)
    console.error(change.op, change.section, change.key);
  process.exit(1); // the realm drifted from the committed file
}
```

The dry run changes nothing, so a read-only account runs it. CI runs the example against a running
QAuth: an export, a check that passes, a client renamed outside the file, and the check that then
fails. The `realm-file` command ([Realm file](/operate/realm-file/)) does the same from a shell.

## Approvals

A security operation, such as creating a client or a realm, deleting a client or applying a realm
file that changes a credential, runs only with a human admin's approval: a service account never
approves. Its account holds `security-admin` and asks for `qauth:admin:security`, and for
`qauth:admin:read` to read the approval while it waits. The client files
the approval for exactly the request, and the call resolves to `pendingApproval`:

```ts
const outcome = await admin.clients.create(
  {
    path: { realmId },
    body: {
      name: 'Notes',
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectUris: ['https://app.example.com/callback'],
      scopes: ['openid', 'email', 'offline_access'],
      tokenEndpointAuthMethod: 'client_secret_basic',
    },
  },
  { reason: 'CI creates the Notes client' }
);
if (outcome.kind === 'pendingApproval') {
  console.log(`Approve it at ${outcome.approval.approvalUrl}`);
  await admin.waitForApproval(outcome.approval.id, {
    realmId,
    timeoutMs: 5 * 60_000,
  });
  const done = await outcome.retry(); // the same request, once, with the approval
}
```

The approver reads `reason` beside the change. `waitForApproval` rejects with an `ApprovalError`
whose `reason` is `timeout`, `denied`, `cancelled`, `expired` or `consumed` when the approval does
not come. Whether an operation needs one is the API's rule, not the client's:
[Security operations](/reference/security-operations/) lists them.

## Errors

| Error                     | When                                                                                |
| ------------------------- | ----------------------------------------------------------------------------------- |
| `AdminConfigurationError` | The options cannot work, such as plain `http` to a host that is not loopback        |
| `AdminTokenError`         | No admin token: discovery failed, or the token endpoint refused                     |
| `AdminApiError`           | The API refused the call: `status`, its `code` (such as `forbidden`), and `traceId` |
| `AdminResponseError`      | An answer the client cannot read, such as a redirect, which it never follows        |
| `ApprovalError`           | An approval that lets the operation not run                                         |

Quote `traceId` to an operator: the server logged the request under it. No error holds a token, a
proof or a key.

## Reference

The package's [README](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/admin/README.md) has
pagination, the workload token, your own DPoP key, and every option.
