---
title: Write a preset plugin
description: How a provider plugin in its own repository builds on QAuth's generic OpenID Connect client through @qauth-labs/plugin-sdk alone — the preset's shape, a minimal example, what a preset may set beyond a realm's provider, the preset test kit, and how a deployment loads it.
sidebar:
  order: 7
lastVerified: '2026-12-30'
---

> **Experimental.** A preset is a plugin on the AuthMethod contract, QAuth's plugin API, the
> experimental item [`plugin-api`](/reference/experimental-features/#plugin-api). It may change in
> a minor release without a deprecation window
> ([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §4).

A **preset** is a plugin for one named OpenID Connect provider. It holds the provider's facts (its
issuer, its origins, how QAuth authenticates to it) and its claim rules, and nothing of the
protocol. The server builds its sign-in method on its own
[generic OpenID Connect client](/extend/auth-method-contract/#the-generic-openid-connect-client):
discovery, PKCE with S256, `state` and `nonce`, the ID token and key set checks, the token request
and the signer call are the server's. A fix to that code reaches every preset with a server
release, and no plugin carries its own copy.

Every provider plugin lives in its own repository, depends only on the published plugin SDK,
`@qauth-labs/plugin-sdk`, and has its own version line
([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §3). The server's code names no
provider.

## A minimal preset

The package's entry point exports the preset as `upstreamOidcPreset`, made with
`defineUpstreamOidcPreset`:

```ts
import { defineUpstreamOidcPreset } from '@qauth-labs/plugin-sdk';
import { z } from 'zod';

export const upstreamOidcPreset = defineUpstreamOidcPreset({
  id: 'example-idp',
  type: 'example_idp',
  display: { name: 'Example IdP' },
  origins: ['https://idp.example.com'],
  configSchema: z.strictObject({
    clientId: z.string().min(1).max(255),
    clientSecret: z.string().min(1).max(1024).meta({ writeOnly: true }),
  }),
  upstreamConfig: (config) => ({
    issuer: 'https://idp.example.com',
    clientId: config.clientId,
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: config.clientSecret,
    },
  }),
  // The issuer is fixed: no member of the config moves the secret.
  secretDestinationMembers: [],
});
```

`defineUpstreamOidcPreset` runs the checks the server's loader runs, throws an
`AuthMethodContractError` that lists every problem, and returns the preset frozen, with the
contract version of the SDK release (`AUTH_METHOD_CONTRACT`). A server refuses a preset written
against another version, so pin the SDK to the QAuth release you build for.

## The preset's members

The SDK's type is `UpstreamOidcPresetOptions<TConfig>`; `UpstreamOidcPreset` is the same with its
`contract`.

| Member                     | What it is                                                                                                                                                                                                                                                                                                                   |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                       | Its AuthMethod id, the admin API's name for it. Never `oidc`, which the generic client holds.                                                                                                                                                                                                                                |
| `type`                     | Its AuthMethod type: the attributes' source, and the route segment of `/upstream/<type>/callback`, the `redirect_uri` to register at the provider. Never one that starts with `oidc_`, the generic client's namespace.                                                                                                       |
| `display`                  | Its name, and optionally its icon, on the sign-in pages.                                                                                                                                                                                                                                                                     |
| `origins`                  | The `https` origins the provider answers on, one to eight. The issuer and every endpoint, set by hand or discovered, must be on one of them, so the client secret reaches no other host.                                                                                                                                     |
| `configSchema`             | A Zod schema of what an admin sets for a realm. Its client secret is a member marked `.meta({ writeOnly: true })`, which the server stores encrypted and never shows.                                                                                                                                                        |
| `upstreamConfig`           | A function of the parsed config that makes the client's config, `UpstreamOidcProviderConfig`, at every use.                                                                                                                                                                                                                  |
| `secretDestinationMembers` | Optional. The config members that shape the issuer or the token endpoint `upstreamConfig` makes, by path, such as a tenant. A configure that changes one must send the client secret again. Without it, a change of any member asks for the secret again: the safe default. `[]` promises that no member moves the provider. |
| `clientAssertions`         | Whose client the signer's assertions speak for, as data. Required when the client authenticates with `signed_client_secret` or `private_key_jwt` ([below](#what-a-preset-may-set-beyond-a-realms-provider)).                                                                                                                 |
| `responseMembers`          | Optional. Members of the authorization response the callback reads, beside the protocol's own.                                                                                                                                                                                                                               |
| `identityClaims`           | Optional. Claims the identity gets besides the provider's, from those members and the config.                                                                                                                                                                                                                                |
| `loginPrompt`              | Optional. `false` for a provider that takes no `prompt=login`: where a sign-in must be a new one, the client then sends `max_age=0` and asks for `auth_time` alone.                                                                                                                                                          |
| `attributes`               | Optional. The attributes the claims map to; `UPSTREAM_STANDARD_ATTRIBUTES` unless set.                                                                                                                                                                                                                                       |

`UpstreamOidcProviderConfig` is the generic client's config: `issuer`, `clientId`,
`clientAuthentication`, and optionally `scopes`, `endpoints` set by hand, `responseMode`
(`query` or `form_post`), `idTokenSigningAlgorithms`, `fetchUserinfo` and `tenantIssuer`. The
server parses it with its own schema at every use; a config whose URLs are off the preset's
origins is refused there, so nobody signs in with it, and the log of the sign-in says why. The admin
API runs none of the preset's code: it checks a config against the package's
[manifest](/extend/auth-method-contract/#the-manifest) alone, and refuses
[what that shows is wrong](/extend/auth-method-contract/#what-a-configure-refuses).

## What a preset may set beyond a realm's provider

A realm's admin configures a generic provider with an issuer and a client. A preset may also set
these, which no admin can:

- **A client secret the signer signs**
  (`clientAuthentication: { method: 'signed_client_secret', signingAlgorithm, assertionIssuer }`):
  for a provider that takes no static secret but a JWT in the `client_secret` form member. The
  signer role signs it for each token request with the realm's `upstream_client_assertion` key for
  the preset's type: `iss` is `assertionIssuer` when the preset sets it, and the client id
  otherwise, `sub` the client id, and it lives sixty seconds. `assertionIssuer` is a string of at
  most 255 characters, such as Sign in with Apple's Team ID, which a preset usually takes from its
  config; `signingAlgorithm` is `RS256`, `ES256` (the default) or `EdDSA`. Neither the signer nor the
  admin API runs plugin code, so the preset says in `clientAssertions` which config members hold the
  client id and the assertion issuer, and with which algorithm. The admin API reads them from a
  realm's config and stores them beside it, at each configure and enable, and the signer reads them
  there. They must be what `upstreamConfig` makes: a config for which the two differ is refused at every
  sign-in. The admin API reads them as the admin sent them, with the schema's defaults, so give these
  members no `.trim()` or other transform. No secret is stored and the plugin holds no key. A
  provider that issues the key itself, as Apple does, has it imported into the realm's key store
  ([A provider-issued client-assertion key](/operate/keys/#a-provider-issued-client-assertion-key)).

  ```ts
  clientAssertions: [
    { clientIdMember: 'servicesId', assertionIssuerMember: 'teamId', algorithm: 'ES256' },
  ],
  ```

  An entry's `when` limits it to some configs, by the value a member must hold (`null` for one that is
  not set): `{ 'clientAuthentication.method': 'private_key_jwt' }`. The first entry that fits counts.
  Both the client id and the assertion issuer are plain string members of the config, never a value
  the preset's code makes up.

- **A multi-tenant issuer** (`tenantIssuer: { template, tenantClaim }`): for a provider whose shared
  endpoints serve many tenants. The template holds `{tenantid}` once, in its path
  (`https://idp.example.com/{tenantid}/v2.0`), and a token is accepted only when its `iss` is the
  template with its own `tenantClaim` value in place. That check binds a token to its own tenant;
  it does not restrict sign-in to one tenant, so an issuer template takes every tenant the shared
  endpoint serves. A preset that should take one tenant sets that tenant's issuer, without
  `tenantIssuer`, and a token of any other tenant is refused.
- **Response members** (`responseMembers`): at most four members the provider sends beside the
  protocol's parameters, each with a map. A provider that answers by `form_post` posts the response
  cross-site; the client bounces it to the `GET` callback, and each member rides on in the URL as
  its map makes it, at most 1024 characters, or is dropped. The callback maps the carried value
  again, so a map must give its own output back unchanged. The request log censors each loaded
  preset's members. A member is the browser's to choose, never signed by the provider.
- **Identity claims** (`identityClaims({ claims, response, config })`): claims set over the
  provider's, such as a name from a response member. A preset never sets `sub` or a claim only the
  ID token carries (`UPSTREAM_ID_TOKEN_ONLY_CLAIMS`), and it may remove a claim the provider vouches
  for (`email`, `phone_number` and their `*_verified` flags, `UPSTREAM_VERIFIED_CLAIM_PAIRS`) but
  never set one: a value it makes up is never taken as verified. No other claim it sets makes an
  attribute verified either, since the server's client checked only the provider's claims.
- **Attribute rules** (`attributes`): which claims become the account's attributes, under which
  key, and when one is verified (`verified: (claims) => upstreamClaimIsTrue(claims, 'email_verified')`).
  Without `verified`, an attribute is never verified. A rule's `verified` sees only the provider's
  claims, never one the preset set, and an attribute read from a claim the preset set is never
  verified.

## Check it with the preset kit

`checkUpstreamOidcPreset(preset, scenario)` of `@qauth-labs/plugin-sdk/testing` checks what it can
without the server, in any test runner, and throws an `AuthMethodContractError` that names each
problem:

- the static checks `defineUpstreamOidcPreset` runs;
- the package's [manifest](/extend/auth-method-contract/#the-manifest) can be made, and its JSON Schema
  takes every scenario config;
- `clientAssertions` names the client id, the assertion issuer and the algorithm that `upstreamConfig`
  makes for every scenario config, and none for a config whose client the signer signs nothing for;
- `secretDestinationMembers`, when set, names each plain member that moves the issuer or the token
  endpoint when the kit leaves it out of a scenario config or gives it another value the schema takes.
  It finds what those values show, so it is no proof that the list is whole;
- every scenario config passes the schema, and `upstreamConfig` makes a provider config for it whose
  URLs are `https` and on the preset's origins, with a tenant template whose `{tenantid}` is in its
  path;
- the client secret is the value of a `writeOnly` member, and no such member's value is anywhere
  else in the provider config;
- a signed client secret's `assertionIssuer`, when set, is a string of 1 to 255 characters without
  a control character, and no other client authentication method sets one;
- each response member's map keeps its output within 1024 characters and gives it back unchanged;
- `identityClaims` sets neither `sub`, a claim only the ID token carries, nor a claim the provider
  vouches for.

```ts
import { checkUpstreamOidcPreset } from '@qauth-labs/plugin-sdk/testing';

import { upstreamOidcPreset } from './index.js';

it('is a preset the server can build', () => {
  checkUpstreamOidcPreset(upstreamOidcPreset, {
    configs: [
      { clientId: 'kit-client', clientSecret: 'kit-secret-value-0123' },
    ],
  });
});
```

The full sign-in is the plugin's own end-to-end test against the released server image, with the
plugin added on top, as an operator adds it.

## Package, load and enable it

Publish it as any plugin
([Write a plugin in your own repository](/extend/auth-method-contract/#write-a-plugin-in-your-own-repository)):
the compiled JavaScript with the [manifest](/extend/auth-method-contract/#the-manifest) its build
writes, `@qauth-labs/plugin-sdk` under `dependencies` and `zod` under `peerDependencies`. A package
exports an `upstreamOidcPreset` or an `authMethod`, never both.

A deployment loads it only when `AUTH_METHOD_PLUGINS` names it and `PLUGIN_API_ENABLED` is on; no
provider plugin is on the server's first-party list. The boot logs each plugin it loads with how
its method was built (`kind: "upstream-oidc-preset"`), and says why it skipped one. Each realm then
has it off until an admin configures and enables it with the
[plugin operations](/extend/auth-method-contract/#installing-and-enabling-a-plugin).

## How its attributes rank

Claim resolution asserts the highest-ranked verified attribute: `wallet`, then the `oidc_*`
providers, then `self_reported`. A method the loader built from a preset ranks with `oidc_*`,
because the server's own client checked the provider's ID token. The sign-in records that on each
attribute it writes for the method (`provenance: { "builtFrom": "upstream-oidc-preset" }`), so a
process that loads no plugin, such as one of the `api` role that serves the token endpoint, ranks
it the same, and a type another package serves later does not re-rank what this one wrote. A
plugin that exports its own `authMethod` keeps an unknown rank, below `self_reported`, whatever its
type, and no plugin's type starts with `oidc_`.

## Examples

QAuth's own presets are written this way, each in its own repository: `qauth-labs/plugin-google`
(#1074), `qauth-labs/plugin-microsoft` (#1075), a multi-tenant provider with an issuer template,
and `qauth-labs/plugin-apple` (#1076), with a signed client secret and a `form_post` response
member. Its operator imports the key Apple issues
([Sign in with Apple, step by step](/operate/keys/#sign-in-with-apple-step-by-step)), and its
config's Team ID is the signed secret's `assertionIssuer`. Version `0.2.0` of each is the one written
against the contract on this page, for QAuth `0.4`.
