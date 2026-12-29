# @qauth-labs/server-realm-policy

The realm policies of QAuth as one typed schema with a version
([ADR-019 Decision 10](../../../docs/adr/019-deployment-topology-and-trust-boundaries.md),
[ADR-018 §5](../../../docs/adr/018-1-0-scope-and-stability.md), issue #514). The admin API's realm
representation, the realm file, the diff of two configurations and the rule that decides which
changes need `qauth:admin:security` all come from it, and so does the docs page
[`reference/realm-policies`](../../../apps/docs-site/src/content/docs/reference/realm-policies.md).

It is a plain library over Zod and `@qauth-labs/shared-validation` (for the closed list of security
effects, `SECURITY_EFFECTS`). The policy store below keeps the policies on the realm row (#516),
through a storage port the database library implements; the flows read them from there in the
issues that follow (#527, #528, #529, #534).

## Fields

A field is a Zod type plus its annotations, all of them required:

```typescript
import { policyField } from '@qauth-labs/server-realm-policy';
import { z } from 'zod';

const minScore = policyField(z.number().int().min(0).max(4), {
  seedEnv: 'PASSWORD_MIN_SCORE', // the environment key that seeds a new realm, or null
  default: 2, // the value when that key is not set
  direction: 'higher-is-stricter', // which way is stricter
  securityWhen: 'loosening', // never | loosening | any-change
  effects: ['credential-path'], // what makes a security change one (empty for never)
  secret: false, // write-only, never stored or returned
  environmentBound: false, // left out of a sandbox promotion unless selected
  doc: {
    summary:
      'The lowest zxcvbn strength score, from 0 to 4, a new password may have.',
    link: 'https://docs.qauth.dev/reference/realm-policies/#password',
  },
});
```

`policyField` refuses a definition that leaves out an annotation, names an unknown direction, rule
or effect, has a default its type refuses or that is not plain JSON, has a type with no JSON Schema
or, when not secret, one that accepts `undefined`, is `ordered` over a type that accepts a value
outside the order, or is a secret that is not `opaque`, `any-change` and default `null`. The
registry checks every field it registers the same way and keeps a frozen copy (`copyPolicyField`),
so a field from another copy of the library, or a forged one, meets the same rules and cannot
change once registered.

The directions are `lower-is-stricter`, `higher-is-stricter`, `true-is-stricter`,
`false-is-stricter`, `ordered([...])` (from the loosest value to the strictest),
`subset-is-stricter` (allowed values), `superset-is-stricter` (required values) and `opaque`. A
change the schema cannot place, such as a value outside an order or a direction it does not know,
counts as a loosening.

## Groups and the registry

`REALM_POLICY_REGISTRY` holds the built-in groups: `tokens`, `sessions`, `accounts`, `signIn`, `password`,
`bruteForce`, `botChallenge`, `passkeys`, `ceremonyApp`, `registration`, `mail`, `posture`,
`retention`, `brand`, `localization` and `admin`. The `brand` group refuses a primary and
background colour pair under 4.5:1 contrast (WCAG 2.2 AA) in its type, so every view, an import
included, refuses it. Another area adds its own:

```typescript
import { registerPolicyGroup } from '@qauth-labs/server-realm-policy';

registerPolicyGroup('mfa', { required: policyField(/* ... */) });
```

A group name is taken once, in any case. `createPolicyRegistry()` makes an empty registry, for
tests.

## What it builds

```typescript
import {
  defaultsFromEnv,
  diffPolicies,
  parseRealmPolicies,
  toJsonSchema,
  toRealmPoliciesRepresentation,
} from '@qauth-labs/server-realm-policy';

const policies = defaultsFromEnv(env); // a new realm's policies; env as parsed, or raw strings
const {
  changes,
  class: needs,
  effects,
} = diffPolicies(stored, write, {
  setSecrets: ['mail.smtp.password'], // what the secret store holds; no document does
});
// In the write, a secret's value sets it, null clears it, and leaving it out keeps it.
// changes: [{ path: 'password.minScore', before: 2, after: 1, direction: 'loosening',
//             class: 'security', effects: ['credential-path'], ... }]
const stored = parseRealmPolicies(row.policies); // defaults filled, unknown members refused
const representation = toRealmPoliciesRepresentation(stored, [
  'mail.smtp.password',
]);
// representation.mail.smtp.passwordSet === true; the value itself is never there
const schema = toJsonSchema('representation'); // or 'document' (the realm file), 'input'
```

The three views:

- `document`: the stored policies and the realm file's `policies`. No secret appears.
- `input`: a write. A secret field may be set here, or cleared with `null`, and is marked
  `writeOnly`. The representation's `<name>Set` is accepted (`readOnly`) and dropped, so a
  representation sent back changes nothing.
- `representation`: what the admin API returns. A secret `<name>` appears as `<name>Set`. Every
  member must be present: its Zod schema never fills a default, so a serialiser built on it cannot
  show a loosened realm as a strict one, and it strips any member it does not name.

## The policy store

`createPolicyStore` reads and writes one realm's policies as one document, over a
`RealmPolicyStorage` port. The realm row keeps four fields in the columns that held them before
(`access_token_lifespan`, `refresh_token_lifespan`, `dynamic_registration_allowed_scopes`,
`max_environment_laxity`) and every other one in `realms.policies`; the port joins and splits the
two forms, so the store sees one document. `@qauth-labs/fastify-plugin-realm-policy` builds it over
the realms table as `fastify.policyStore`.

```typescript
const store = createPolicyStore({
  storage,
  seeds: defaultsFromEnv(env),
  secrets,
});

store.ofRealm(row); // the policies of a realm row already loaded: no query
await store.get(realmId); // { version, hasPolicies, schemaVersion, policies }
await store.update(
  realmId,
  { password: { minScore: 3 } },
  { expectedVersion: 4, tx }
);
await store.seedRealms(tx); // at boot: fill realms with no policies, complete missing fields
```

- `version` is the realm's `policies_version`: the admin API's `ETag`. `update` takes a JSON Merge
  Patch (RFC 7396) and changes nothing unless the realm still has `expectedVersion`
  (`PolicyVersionConflictError`); a refused merged document throws `PolicyValidationError`.
- A secret field in a patch goes to the `RealmSecretStore` in the same transaction (`put`, `isSet`,
  `getForUse`; implemented by #529), never into the stored document. With no secret store the write
  is refused (`PolicySecretStoreUnavailableError`).
- A realm with no policies yet (`version` 0, created before migration 0046) reads as its fill: the
  seeds, with the values of its row the server read before (the environment ceiling, a non-empty
  dynamic registration allowlist). A field missing from a stored document, which a later release
  added, reads as its seed; `seedRealms` writes both once, reading the row locked (the storage's
  `readLocked`) and writing with `UPDATE ... WHERE policies_version = <read>`, so the first node to
  boot wins and a plain write of the row is never overwritten.
- Members of a stored document this release does not know (a later release's) are skipped on read
  and carried over on write, so a node of the previous release never drops them during a rolling
  upgrade.
- A document of an older schema version is read through the upgrades from its version
  (`REALM_POLICY_UPGRADES`, #908): `update` patches the upgraded document and stores it under this
  release's version, and `seedRealms` does so once at boot (`upgraded`). A document of a later
  version is read with this release's schema and never written: `update` refuses it
  (`PolicySchemaVersionError`, `reason: 'newer'`) and `seedRealms` leaves it as it is (`skipped`).
  One of an older version that no upgrade reaches is refused on read and on write, never read with
  the new schema, and `seedRealms` reports it (`skipped`, `reason: 'no-upgrade'`).
- A list a fill keeps from the row loses its repeats, as `defaultsFromEnv` drops them.
- `seedKeysSetIn(process.env)` names the seed keys the environment sets, which a realm with
  policies ignores.

## Versions

`REALM_POLICY_SCHEMA_VERSION` is `1-rc.8`. Before QAuth 1.0.0 a breaking change raises the rc
number; from 1.0.0 it is `1`, and every change inside it is additive: a new field with a default,
never a removal. `1-rc.1` (#517) bounds `bruteForce.windowSeconds` and
`bruteForce.lockoutSeconds` at 86400 (a day); a realm that stored more under `1-rc.0` reads the
bound. `1-rc.2` (#1118) drops a stored `null` of `ceremonyApp.errorPage`, so the first boot fills
it once from `CEREMONY_APP_ERROR_PAGE`, which 0.2.4 did not have. `1-rc.3` (#526) makes an entry
of `admin.workloadIssuers` an object naming the issuer, audience and subject of a CI workload token
and the service account it acts as; a stored issuer URL alone is removed. `1-rc.4` (#696) sets the
brute-force floor: `bruteForce.maxAttempts` at most 100, `bruteForce.windowSeconds` and
`bruteForce.lockoutSeconds` at least 60; a stored value past the floor reads as the floor. `1-rc.5`
(#1504) sets the least `signIn.stepUp.freshSignInSeconds` to 60; a stored number under it reads as 60.
`1-rc.6` (#1094) makes the person's display name the default of `userProfile.fields`; a realm that
stored no schema keeps having none. `1-rc.7` (#1603) gives `bruteForce` the password failure ladder
to rule: `bruteForce.maxAttempts` is at most 5 and `bruteForce.lockoutSeconds` at least 900, a stored
value past either reads as it, and `bruteForce.enabled` and `bruteForce.windowSeconds` are removed.
`1-rc.8` (#1508) keeps QAuth's words for what a connected app may do and for the confirmation of a
security change; a stored `localization.overrides` text of such a message is removed.

A release that changes the version ships an upgrade from the one before it, appended to
`REALM_POLICY_UPGRADES` (`src/lib/upgrades.ts`): a function from a stored document of the old
version to one of the new, never looser than stored. `src/lib/version.ts` lists what else the
change ships (a test, the storage's join and the secret store's move when a field they hold
moves, a release note on the rolling upgrade). The contract test fails while the upgrades do not
lead from the first stored version, `FIRST_REALM_POLICY_SCHEMA_VERSION`, to the current one.
`compareSchemaVersions` orders two versions: `1-rc.0` < `1-rc.1` < `1` < `2-rc.0`.

## Tests

```bash
pnpm nx test server-realm-policy  # unit and contract tests
pnpm nx test docs-checks -- -u    # regenerate reference/realm-policies.md
```

The contract test checks every registered field: all annotations present, every secret write-only,
every security field naming an effect, and each seed key agreeing with the configuration key
registry of `@qauth-labs/server-config` (role, path, secrecy and default). The checks against the
docs site (the committed page, and every field's docs link) live in the `docs-checks` project
(`apps/docs-checks`), so a docs edit does not mark this library's dependents affected.
