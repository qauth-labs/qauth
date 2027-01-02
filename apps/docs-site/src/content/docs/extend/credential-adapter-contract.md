---
title: The credential adapter contract
description: The experimental plugin API for agents' credentials on other platforms — what an adapter answers, the rules it keeps, what it is handed, its manifest, the test kit that checks it on a platform you bring, and how to write one in its own repository with @qauth-labs/plugin-sdk.
sidebar:
  order: 7
lastVerified: '2027-01-02'
---

> **Experimental.** The credential adapter contract is part of QAuth's plugin API, the
> experimental item [`plugin-api`](/reference/experimental-features/#plugin-api). It may change in a
> minor release without a deprecation window
> ([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §4).

A **credential adapter** teaches QAuth one outside platform, such as a code host. With it, an agent
gets a credential there that lives for a short time and can do only what the agent may
([ADR-014](/reference/records/adr/014-agent-authority-tree/) §9). Every adapter lives in its own
repository, depends only on the published plugin SDK, `@qauth-labs/plugin-sdk`, and has its own
version line. The server's code names no platform
([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §3).

**What exists today** is the contract, `qauth-credential-adapter/1-rc.0`, and its test kit. No
release of the server loads an adapter: the credential service that calls one is a change of its
own, #1716. The members are all here now, those included that only an agent's own identity needs, so
that an adapter written today does not need a new release for them.

## Who decides what

QAuth decides what a credential may do **before** it calls an adapter, and compares what the adapter
answers with what it asked for. So the contract names no tree, no node, no agent and no scope. An
adapter does three things: it maps places and permissions to its platform's own, asks the platform
for exactly those, and says what it got.

## The adapter

A package exports its adapter as `credentialAdapter`:

| Member               | What it is                                                                                                                                                              |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `contract`           | The contract version the adapter is written against, `CREDENTIAL_ADAPTER_CONTRACT`.                                                                                     |
| `name`               | 1 to 32 lower-case letters, digits and hyphens. An operator gives an agent type [rights](/operate/clients/) by this name, so it stays the same in every release.        |
| `configSchema`       | A Zod object schema of the adapter's config, such as the address of a platform people host themselves. It holds no secret: a member marked `writeOnly` is refused.      |
| `deletable`          | Whether the platform has a call that deletes a credential. Where it has none, a credential works until it expires, whatever is revoked at QAuth: say so in your README. |
| `resolveResource()`  | What the platform says a location is: its immutable `id`, the `account` it belongs to (`id` and `login`) and the `installationId` of the identity that reaches it.      |
| `vend()`             | Asks the platform for one credential, for `resources` (answers of `resolveResource()`, all of one installation), `permissions` and the `identity` it is vended from.    |
| `deleteCredential()` | Deletes a credential at the platform. One that is gone already counts as deleted. With `deletable: false` it rejects with `refused`.                                    |
| `ownIdentities`      | Optional: [what an agent's own identity needs](#identities-of-an-agents-own).                                                                                           |

Every function takes its [context](#what-an-adapter-is-handed) last. Ids are text everywhere: some
platforms' numeric ids are past `Number.MAX_SAFE_INTEGER`, and `JSON.parse` rounds those. Read such
an id from the text of the answer, with the `source` that `JSON.parse` hands a reviver.

### What `vend()` answers

| Member              | What it is                                                                                                                                          |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `credential`        | The credential: printable ASCII without spaces.                                                                                                     |
| `expiresAt`         | When the platform stops taking it, in epoch milliseconds.                                                                                           |
| `resourceIds`       | The resources the platform granted, by their `id`.                                                                                                  |
| `permissions`       | The permissions the platform granted, in the strings of the request.                                                                                |
| `attribution`       | The `login` and `email` the platform shows as the author of what the credential does, or `null`.                                                    |
| `usage.gitUsername` | The user name that goes with the credential as the password for `git` over https, or `null` for a platform without git.                             |
| `usage.deletion`    | The `method` and `url` that delete the credential, sent with the credential as `Authorization: Bearer`; `null` exactly when `deletable` is `false`. |

## The rules

- **Every request names its lists.** The request to the platform always names its resources and its
  permissions, exactly those it was asked for. A platform may read a missing list as everything.
- **No unknown action is dropped.** When one permission is none the adapter knows, it rejects with
  `unknown_action` and asks the platform for nothing. Without that, an agent would get another
  credential than the one it asked for.
- **The answer is what the platform says.** `resourceIds` and `permissions` come from the platform's
  answer, never from the request, and also when the platform granted more. QAuth compares them,
  deletes a credential that can do more than was asked, and hands out none. A permission that the
  platform adds to every credential, and that no request can leave out, has no string: leave it out,
  and name it in your README.
- **No redirect to another host.** The egress client follows none: a redirect answer comes back like
  any other, with its `location`. An adapter may send the request again to a `location` on the host
  it called, once, as a platform answers for a repository with a new name. It never sends an
  assertion or a credential to another host.
- **Every call goes through `context.egress`**, never `fetch` or a client of your own
  ([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/) Decision 8).
- **No guess.** A read that fails rejects. An adapter answers no old answer and no part of a list.

### Errors

An adapter rejects with a `CredentialAdapterError`, whose `code` is one of a closed list. QAuth vends
nothing for any of them, nor for anything else an adapter throws.

| Code             | When                                                                                       |
| ---------------- | ------------------------------------------------------------------------------------------ |
| `unknown_action` | A permission is none the adapter knows.                                                    |
| `not_found`      | The platform says that the place or the account does not exist, or is out of reach.        |
| `rate_limited`   | The platform takes no more calls for now.                                                  |
| `unavailable`    | The platform did not answer, answered with a `5xx`, or with something that cannot be read. |
| `refused`        | The platform answered, and said no.                                                        |

`credentialAdapterErrorCode(error)` reads the code. Use it in place of `instanceof`: a package may
bring its own copy of the SDK, whose class is another one.

## What an adapter is handed

A context has four members and no other. It holds no key, no database handle and no token of an
agent.

- `config`: the adapter's config, parsed by `configSchema` and frozen.
- `egress`: `request({ method, url, headers, body })`, for `https` URLs alone. It resolves with the
  platform's answer, whatever its status.
- `signAppAssertion({ lifetimeSeconds })`: the platform's app assertion, a JWT that says for at most
  600 seconds that its bearer is the identity the context is for. QAuth's signer holds the key and
  writes the claims: `iss`, the identity's `upstreamId`, `iat` and `exp`. So an adapter signs nothing
  else with that key, and nothing for another identity.
- `log`: a logger's four levels. Never log an assertion or a credential.

## Identities of an agent's own

An agent can act on a platform under an identity of its own
([ADR-016](/reference/records/adr/016-agent-platform-bindings/) §1 and §2). On some platforms such an
identity is public, and anyone can install it, so QAuth has to find and remove the installations of
strangers. An adapter that serves such identities has `ownIdentities`, with all four functions:

| Member                                 | What it answers                                                                                                                                                                                                 |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `identify()`                           | The identity the key opens, as the platform says it: the app's `upstreamId`, the `externalId` of the account that acts, its `login` and `email` or `null`, and `proof`, the platform's answer without a secret. |
| `readAccount({ login })` or `({ id })` | An account, by login or by id. They are apart, since a login may be made of digits alone.                                                                                                                       |
| `listInstallations()`                  | Every installation of the identity, with its account. It rejects when one page cannot be read.                                                                                                                  |
| `removeInstallation(id)`               | Removes one. One that is gone already counts as removed.                                                                                                                                                        |

`ownIdentities.installationNotice` says how the platform signs its notice of a new installation. It
is data: QAuth checks the signature itself, no code of the adapter sees the notice, and QAuth reads
the installation from the platform before it acts on one.

```ts
installationNotice: {
  signatureHeader: 'x-code-signature', // in lower case
  signaturePrefix: 'sha256=', // or ''
  algorithm: 'hmac-sha256', // of the raw body, in hexadecimal
  installationIdMember: 'installation.id', // where the JSON body names it
},
```

## The manifest

A package ships `qauth-plugin.json` at its root, which QAuth reads before it runs any code of the
package. It holds three members:

| Member         | What it is                                                                     |
| -------------- | ------------------------------------------------------------------------------ |
| `contract`     | `qauth-credential-adapter/1-rc.0`. A package that names another is not loaded. |
| `name`         | The adapter's `name`.                                                          |
| `configSchema` | The JSON Schema (2020-12) of the config an operator writes.                    |

A manifest without `contract`, with another contract or with a member that is not in the table is
refused, with the reason. Never write it by hand: `credentialAdapterManifest` makes it from the
package's exports, as the last step of the build.

```ts
// build-manifest.ts, run once the package is compiled
import { writeFileSync } from 'node:fs';

import {
  CREDENTIAL_ADAPTER_MANIFEST_FILE,
  credentialAdapterManifest,
} from '@qauth-labs/plugin-sdk/credential-adapter';

import * as plugin from './index.js';

writeFileSync(
  CREDENTIAL_ADAPTER_MANIFEST_FILE,
  `${JSON.stringify(credentialAdapterManifest(plugin), null, 2)}\n`
);
```

The config's JSON Schema follows the rules of a
[sign-in method's](/extend/auth-method-contract/#the-manifest): a pattern has no flag that changes
what it matches, and a metadata key of your own starts with `x-`.

## Check it with the kit

`checkCredentialAdapter(adapter, scenario)` runs an adapter on a platform you bring: a fake in the
same process, or a server of its own. It works in any test runner, and refuses to run with
`NODE_ENV=production`.

```ts
import { test } from 'node:test';

import { checkCredentialAdapter } from '@qauth-labs/plugin-sdk/testing/credential-adapter';

import { credentialAdapter } from './index.js';
import { createPlatform } from './fake-platform.js';

test('meets the credential adapter contract', async () => {
  const platform = createPlatform();
  await checkCredentialAdapter(credentialAdapter, {
    config: {},
    identity: { upstreamId: '4711' },
    // At least two of each, all of one installation.
    locations: [
      'https://code.example/acme/one',
      'https://code.example/acme/two',
    ],
    permissions: ['contents:read', 'issues:write'],
    missingLocation: 'https://code.example/acme/none',
    egress: (request, options) => platform.answer(request, options),
    credentialRequest: (request) => platform.readCredentialRequest(request),
  });
});
```

You say two things about the platform. `egress` answers each call as the platform would. It keeps
track of its credentials and installations, since the kit deletes some, and it grants
`options.alsoGrant` beside what it was asked for when the kit says so. `credentialRequest` reads from
a request which resources and permissions it asks a credential for, and leaves out a list that the
request does not have.

The kit resolves with the names of the rules it checked and rejects with a
`CredentialAdapterContractError` that lists every problem, each behind the name of its rule:

| Rule                 | What fails it                                                                                                                                            |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `static`             | A member is missing or malformed, or the contract is another one.                                                                                        |
| `manifest`           | The manifest cannot be made, or its JSON Schema does not take the scenario's config.                                                                     |
| `resolve-resource`   | An id is no text, changes between two calls, or is the same for two locations.                                                                           |
| `not-found`          | A location the platform does not have does not reject with `not_found`.                                                                                  |
| `vend`               | The answer has another shape than the contract's, or is expired.                                                                                         |
| `explicit-lists`     | A request for a credential has no resource list or no permission list, or another one than was asked for.                                                |
| `nothing-wider`      | The answer names a resource or a permission that was not asked for.                                                                                      |
| `platform-grant`     | The platform granted more than was asked, and the answer does not say so.                                                                                |
| `unknown-action`     | An unknown permission is dropped, or passed on to the platform.                                                                                          |
| `failures`           | A lost connection or a `503` does not reject with `unavailable`, a `429` with `rate_limited`, or a `403` with `refused`.                                 |
| `no-redirect`        | An assertion or a credential goes to the other host that a redirect names.                                                                               |
| `deletion`           | The platform still takes a deleted credential, or does not take the call of `usage.deletion`.                                                            |
| `own-identities`     | The identity is another one, an account reads differently by login and by id, a list is answered without its last page, or a removed installation stays. |
| `egress-only`        | The adapter called `fetch`, or opened a connection through Node.                                                                                         |
| `secrets-not-logged` | A log line carries an assertion or a credential.                                                                                                         |

The kit refuses the network to the adapter alone. Your platform may use it, so it can be a real
server on your machine. Where it checks the signature of an assertion, give the scenario a
`signAppAssertion` of your own.

`libs/sdk/plugin-sdk/testing/sample-credential-adapter.fixture.ts` is a sample adapter that passes,
with its fake platform. `libs/sdk/plugin-sdk/src/testing/credential-adapter/kit.test.ts` shows the
broken ones, each with what the kit says.

## Publish it

Publish it as [any plugin](/extend/auth-method-contract/#write-a-plugin-in-your-own-repository): the
compiled JavaScript with `qauth-plugin.json`, both named in `files`; `@qauth-labs/plugin-sdk` under
`dependencies`, since the contract's constants are part of the adapter at run time; and `zod` under
`peerDependencies`, so that the config schema is built with the server's own copy.

The contract has a version of its own, `CREDENTIAL_ADAPTER_CONTRACT_VERSION`, apart from the
AuthMethod contract's. It is a release candidate until QAuth 1.0.0. A breaking change raises its
number, and every adapter then needs a new release.
