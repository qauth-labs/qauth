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

**What exists today** is the contract, `qauth-credential-adapter/1-rc.0`, its test kit, and the
[credential service](/integrate/agent-authorization/#get-a-credential-of-another-platform), which
loads the adapters an operator [lists](/operate/images/#credential-adapters) and calls them. No
operator can give it an identity on a platform yet (#1731), so no deployment hands out a credential
so far. The members are all here now, those included that only an agent's own identity needs, so
that an adapter written today does not need a new release for them.

## Who decides what

QAuth decides what a credential may do **before** it calls an adapter, and compares what the adapter
answers with what it asked for. So the contract names no tree, no node, no agent and no scope. An
adapter does three things: it maps places and permissions to its platform's own, asks the platform
for exactly those, and says what it got.

## The adapter

A package exports its adapter as `credentialAdapter`:

| Member               | What it is                                                                                                                                                                                                         |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `contract`           | The contract version the adapter is written against, `CREDENTIAL_ADAPTER_CONTRACT`.                                                                                                                                |
| `name`               | 1 to 32 lower-case letters, digits and hyphens. An operator gives an agent type [rights](/operate/clients/) by this name, so it stays the same in every release.                                                   |
| `configSchema`       | A Zod object schema of the adapter's config, such as the address of a platform people host themselves. What it gives is plain data. It holds no secret: a member marked `writeOnly` is refused.                    |
| `origins()`          | Every `https` origin of the platform the adapter calls with a config, 1 to 8, such as `https://api.code.example`. QAuth refuses a call to any other.                                                               |
| `deletable`          | Whether the platform has a call that deletes a credential. Where it has none, a credential works until it expires, whatever is revoked at QAuth: **its lifetime is the revocation window**. Say so in your README. |
| `impliedPermissions` | Optional: the permissions the platform adds to every credential and no request can leave out, such as `metadata:read`.                                                                                             |
| `resolveResource()`  | What the platform says a location is: its immutable `id`, the `installationId` of the identity that reaches it, and the `account` that installation is on (`id` and `login`).                                      |
| `vend()`             | Asks the platform for one credential, for `resources` (answers of `resolveResource()`, all of one installation), `permissions` and the `identity` it is vended from.                                               |
| `deleteCredential()` | Deletes a credential at the platform. One that is gone already counts as deleted. With `deletable: false` it rejects with `refused`.                                                                               |
| `ownIdentities`      | Optional: [what an agent's own identity needs](#identities-of-an-agents-own).                                                                                                                                      |

Every function takes its [context](#what-an-adapter-is-handed) last. Ids are text everywhere: some
platforms' numeric ids are past `Number.MAX_SAFE_INTEGER`, and `JSON.parse` rounds those. Read such
an id from the text of the answer, with the `source` that `JSON.parse` hands a reviver. An id is at
most 255 printable ASCII characters without spaces.

QAuth decides by `account` whether the identity may act at a place. Where an installation reaches a
place of another account, answer the account the installation is on.

### What `vend()` answers

| Member              | What it is                                                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `credential`        | The credential: 1 to 8192 printable ASCII characters without spaces.                                                                                                                                                     |
| `expiresAt`         | When the platform stops taking it, in epoch milliseconds.                                                                                                                                                                |
| `resourceIds`       | The resources the platform granted, by their `id`, or `'all'`.                                                                                                                                                           |
| `permissions`       | The permissions the platform granted, in the strings of the request, or `'all'`.                                                                                                                                         |
| `attribution`       | The `login` and `email` the platform shows as the author of what the credential does, or `null`.                                                                                                                         |
| `usage.gitUsername` | The user name that goes with the credential as the password for `git` over https, without a colon, or `null` for a platform without git.                                                                                 |
| `usage.deletion`    | The `method` and `url` that delete the credential, sent with the credential as `Authorization: Bearer`; `null` exactly when `deletable` is `false`. The URL is on one of the `origins()` and never holds the credential. |

## The rules

- **Every request names its lists.** The request to the platform always names its resources and its
  permissions, exactly those it was asked for. A platform may read a missing list as everything.
  Where the platform has one level for each permission, the request names the highest of those asked
  for.
- **No unknown action is dropped.** When one permission is none the adapter knows, it rejects with
  `unknown_action` and asks the platform for no credential. Without that, an agent would get another
  credential than the one it asked for.
- **The answer is the whole of what the platform says.** `resourceIds` and `permissions` come from
  the platform's answer, never from the request, and also when the platform granted more. QAuth
  compares them, deletes a credential that can do more than was asked, and hands out none. So leave
  nothing out:
  - a list that the platform's answer does not have, or has as "all", is `'all'`;
  - a granted permission you have no string for is answered in the platform's own words;
  - a permission that every credential has is answered too, and named in `impliedPermissions`;
  - where a granted level covers another that was asked for too, as write covers read, both are
    answered.
- **A location is an agent's text.** One that is no place of your platform, such as a URL of another
  host, rejects with `not_found`. Never call the host a location names.
- **No redirect to another origin.** The egress client follows none: a redirect answer comes back
  like any other, with its `location`. An adapter may send the request again to a `location` on the
  origin it called, once, as a platform answers for a repository with a new name. It never sends an
  assertion or a credential to another origin.
- **A credential of the adapter's own follows the same rules.** Some platforms give the id of a
  private repository to an installation's credential alone. An adapter that needs one asks for it with
  both lists, for no more than it reads, and deletes it before it answers. It also deletes a
  credential that it got for an agent and then cannot answer. QAuth never learns of either.
- **A secret stays in a header or a body.** An assertion or a credential is never in a URL, a log
  line, the message of an error or a `proof`.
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
| `rate_limited`   | The platform takes no more calls for now, also where it says so with a `403` and a header. |
| `unavailable`    | The platform did not answer, answered with a `5xx`, or with something that cannot be read. |
| `refused`        | The platform answered, and said no.                                                        |

`credentialAdapterErrorCode(error)` reads the code. Use it in place of `instanceof`: a package may
bring its own copy of the SDK, whose class is another one.

## What an adapter is handed

A context has four members and no other. It holds no key, no database handle and no token of an
agent.

- `config`: the adapter's config, parsed by `configSchema` and frozen.
- `egress`: `request({ method, url, headers, body })`, for URLs on the adapter's `origins()` alone. It
  resolves with the platform's answer, whatever its status.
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
| `listInstallations()`                  | Every installation of the identity, with its account, or `null` where the platform names none. It rejects when one page cannot be read.                                                                         |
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
package. It holds four members:

| Member         | What it is                                                                            |
| -------------- | ------------------------------------------------------------------------------------- |
| `contract`     | `qauth-credential-adapter/1-rc.0`. A package that names another is not loaded.        |
| `name`         | The adapter's `name`.                                                                 |
| `deletable`    | The adapter's `deletable`: with `false`, nothing ends a credential before it expires. |
| `configSchema` | The JSON Schema (2020-12) of the config an operator writes.                           |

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
    account: { id: '12', login: 'acme' },
    // The first location again: in other letters, or by a former name.
    otherSpellings: ['https://code.example/Acme/One'],
    permissions: ['contents:read', 'issues:write'],
    missingLocation: 'https://code.example/acme/none',
    // For an adapter with ownIdentities.
    ownIdentities: {
      otherInstallation: { id: '77', account: { id: '13', login: 'globex' } },
      isListPaged: true,
    },
    egress: (request, options) => platform.answer(request, options),
    credentialRequest: (request) => platform.readCredentialRequest(request),
  });
});
```

You play the platform in two functions. `egress` answers each call as the platform would:

- it keeps track of its credentials and installations, since the kit deletes some, and refuses the
  deletion of a credential that is gone;
- it grants `options.alsoGrant` beside what it was asked for, and says so in its answer. The
  permission is one of yours, or `kit:unknown-grant`, which stands for one your adapter has no string
  for;
- with `options.withoutLists` its answer leaves out what it granted;
- where it gives the list of installations in pages, the two of the scenario are on two pages.

`credentialRequest` reads from a request which resources and permissions it asks a credential for, and
leaves out a list that the request does not have. Choose `permissions` that do not cover each other, as
write covers read.

The kit resolves with the names of the rules it checked and rejects with a
`CredentialAdapterContractError` that lists every problem, each behind the name of its rule:

| Rule               | What fails it                                                                                                                                                          |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `static`           | A member is missing or malformed, or the contract is another one.                                                                                                      |
| `manifest`         | The manifest cannot be made, or its JSON Schema does not take the scenario's config.                                                                                   |
| `resolve-resource` | An id is no text, differs between two spellings of a place, or is the same for two places. Or the account is not the installation's.                                   |
| `not-found`        | A location that the platform does not have, or one on another host, does not reject with `not_found`.                                                                  |
| `vend`             | The answer has another shape than the contract's, or is expired.                                                                                                       |
| `explicit-lists`   | A request for a credential, in whichever function, has no resource list or no permission list, or `vend()` sends another one than was asked for.                       |
| `nothing-wider`    | The answer names a resource or a permission that was not asked for and is not in `impliedPermissions`.                                                                 |
| `platform-grant`   | The platform granted more than was asked, or did not say what it granted, and the answer does not say so.                                                              |
| `unknown-action`   | An unknown permission is dropped, or passed on to the platform.                                                                                                        |
| `failures`         | A lost connection or a `503`, at any request of a call, does not reject with `unavailable`, a `429` with `rate_limited`, or a plain `403` with `refused`.              |
| `no-redirect`      | An assertion or a credential goes to the other origin that a redirect names.                                                                                           |
| `deletion`         | The platform still takes a deleted credential, or the call of `usage.deletion` does not delete one.                                                                    |
| `own-identities`   | The identity is another one, an account reads differently by login and by id, an installation is missing from the list or has another account, or a removed one stays. |
| `own-origins`      | A call, or `usage.deletion`, names an origin that `origins()` does not.                                                                                                |
| `egress-only`      | The adapter called `fetch`, or opened a connection through Node.                                                                                                       |
| `secrets-kept`     | A log line, an error, a URL or a `proof` holds an assertion or a credential.                                                                                           |

The kit cannot see whether an adapter deletes a credential it got for itself: test that on your own.

The kit refuses the network to the adapter alone. Your platform may use it, so it can be a real
server on your machine. Where it checks the signature of an assertion, give the scenario a
`signAppAssertion` of your own.

`libs/sdk/plugin-sdk/examples/minimal-credential-adapter` is a whole adapter that passes, built on
the published entry points alone, for a code host that does not exist. Read it first. Its
`src/mock-host` is that host: it runs in the test's own process, or as a program with an API over
https, `git` and a control path that makes it fail. Neither is in the npm package.
`libs/sdk/plugin-sdk/src/testing/credential-adapter/kit.test.ts` shows broken adapters, each with
what the kit says.

## Publish it

Publish it as [any plugin](/extend/auth-method-contract/#write-a-plugin-in-your-own-repository): the
compiled JavaScript with `qauth-plugin.json`, both named in `files`; `@qauth-labs/plugin-sdk` under
`dependencies`, since the contract's constants are part of the adapter at run time; and `zod` under
`peerDependencies`, so that the config schema is built with the server's own copy.

The contract has a version of its own, `CREDENTIAL_ADAPTER_CONTRACT_VERSION`, apart from the
AuthMethod contract's. It is a release candidate until QAuth 1.0.0. A breaking change raises its
number, and every adapter then needs a new release.
