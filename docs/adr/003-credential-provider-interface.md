# ADR-003: CredentialProvider Abstraction for Authentication Methods

**Status:** Accepted
**Date:** 2026-03-11
**Authors:** QAuth Team

> **Implementation status (2026-06-24):** Accepted as design; not yet implemented. Per [ADR-007](./007-mcp-first-positioning.md) (MCP-first), the CredentialProvider/federation work is deferred to Phase 4 (long-term).
>
> **Correction (2026-07-21, #304): IMPLEMENTED — the note above is superseded.** The `CredentialProvider` interface and provider registry landed in PR #227 (Epic #224): `libs/server/federation/src/providers/credential-provider.interface.ts` and `password.provider.ts` exist, and the auth engine calls `provider.verify()` in production. A second provider — `WalletProvider` (ADR-004) — has since shipped as a skeleton (#232). Federation (T4) is now the **active** track, not deferred; see the [ADR-007](./007-mcp-first-positioning.md) Activation note (decision #296).

> **Amendment (2026-10-09): the AuthMethod contract extends this interface.** ADR-018 decides
> that upstream sign-in methods plug in through an AuthMethod contract.
> AuthMethod extends `CredentialProvider`. `CredentialProvider` stays the verification half.
> AuthMethod adds the Interaction API steps that ADR-019 defines and the routes an upstream needs.
> The plugin API is the AuthMethod contract as plugins see it. It is public and documented, so
> others can write plugins. It is experimental in 1.0: it stays outside the 1.0 promise and may
> change in a minor release. It becomes stable in 1.x. `WalletProvider.verify()` keeps throwing,
> as a deliberate fail-closed property; wallet sign-in keeps its dedicated seam.
>
> **Amended 2026-10-22: the plugin API is public and experimental.** The note above said "The
> TypeScript plugin API stays internal and outside the 1.0 promise." The maintainer decided on
> 2026-10-10 that the plugin API is public, documented and experimental in 1.0. That decision is
> in [ADR-018](./018-1-0-scope-and-stability.md) §4 and in
> [ADR-019](./019-deployment-topology-and-trust-boundaries.md) Decision 12, and the note now
> agrees with both. Plugins are operator-installed code that runs in-process; ADR-019 Decision 12
> sets the rules they follow.
>
> **Implemented 2026-10-31 (#599): the AuthMethod contract.** It lives in
> `libs/server/federation/src/auth-method/`, versioned `qauth-auth-method/1-rc.0` (`1-rc.1` since
> #950, below) and marked
> experimental in the code, in the types and in the docs (the experimental item `plugin-api`).
> `type`, `verify()` and `extractAttributes()` keep their meaning above. An AuthMethod adds a stable
> `id`, the contract version, default display data, a config schema, the steps it contributes (the
> upstream step, `urn:qauth:ia:upstream:v1-rc.0`), the routes it mounts and `start()`. The registry
> holds AuthMethods beside plain providers in one `type` space, and a duplicate `type` or a method
> that breaks the contract fails the boot. Only the engine's upstream step gets an AuthMethod
> (`resolveAuthMethod`): an AuthMethod's `verify()` resolves for its own callback's results, so
> the generic `resolve(type)` answers a stand-in whose `verify()` rejects. A method's routes mount
> under `/upstream/<type>` on the realm host, and it cannot declare one outside that prefix; the
> host binds each callback to its start (the `binding` `start()` answers, compared in constant
> time before the pending transaction is taken). It is handed its config, the egress client, the
> signer role and a logger: no database handle and no private key, as ADR-019 Decision 12
> requires. The assurance level a method resolves is capped by the caller, `low` by default.
> `WalletProvider` is not an AuthMethod, and its `verify()` keeps throwing.
> The "plugin registry pattern with dynamic discovery" rejected below for the MVP is the layer
> ADR-019 Decision 12 now adds on top of this interface; the plugin runtime that loads installed
> methods is #600.
>
> **Amended 2026-12-23 (#950): the admin side reads a plugin's manifest, never its code.** A plugin
> package ships `qauth-plugin.json`: its id, type and contract version, the JSON Schema of its
> config, its secret members, and which members decide where a secret is sent. A process of the
> `web` role imports the package and holds the code to the manifest; one of the `admin` role reads
> the manifest alone, since configuring a plugin needs the signer role beside it, with the KEK and
> every signing key. This raised the contract to `qauth-auth-method/1-rc.1`.

## Context

Phase 1 authentication logic (password verification, email claim extraction) is implemented directly in the auth service routes. Login looks up a user by email, verifies the password hash, and builds JWT claims from the user record. This works for a single authentication method, but it cannot accommodate multiple methods without expanding the service layer with provider-specific conditionals.

Phase 4 adds wallet federation (OID4VP). Phase 6+ adds external OIDC federation. Each addition would require changes to the authentication core — adding new conditionals, new lookup paths, new claim extraction rules — if the core is not abstracted.

## Decision

Define a `CredentialProvider` interface in `libs/server/federation/`. Every authentication method implements this interface. The authentication engine calls `provider.verify()` and receives a `VerifiedIdentity`. It does not contain provider-specific logic.

```typescript
// libs/server/federation/src/providers/credential-provider.interface.ts

export type AssuranceLevel = 'low' | 'substantial' | 'high'; // eIDAS LoA / ISO 29115

export interface VerifiedIdentity {
  externalSub: string;
  assuranceLevel: AssuranceLevel;
  rawClaims: Record<string, unknown>;
}

export interface UserAttribute {
  source: string;
  attrKey: string;
  attrValue: string;
  verified: boolean;
  expiresAt?: Date;
}

export interface CredentialProvider {
  readonly type: string;
  verify(input: unknown): Promise<VerifiedIdentity>;
  extractAttributes(result: VerifiedIdentity): UserAttribute[];
}
```

The `PasswordProvider` is the Phase 1 implementation:

- `type = 'password'`
- `verify()` accepts `{ email, passwordHash, emailVerified }`, returns `VerifiedIdentity` with `assuranceLevel: 'low'`
- `extractAttributes()` returns the email attribute with the appropriate `verified` flag and `source: 'self_reported'`

The auth engine flow is:

1. Determine `provider_type` from the request (Phase 1: always `'password'`)
2. Look up the appropriate `CredentialProvider` from the registry
3. Call `provider.verify(input)` → `VerifiedIdentity`
4. Upsert `user_attributes` rows from `provider.extractAttributes(identity)`
5. Issue JWT with `sub = users.id`, `email` from verified attributes if present

### Phase 4 Extension

Adding `WalletProvider` does not change the auth engine. It is a new `CredentialProvider` implementation:

- `type = 'wallet'`
- `verify()` validates a Verifiable Presentation per OID4VP
- `extractAttributes()` extracts claims from Verifiable Credentials into `user_attributes` rows with `source: 'wallet'`

The engine calls the same interface. The only change is registering the new provider.

### Provider Placement

All providers live in `libs/server/federation/`:

```
libs/server/federation/
  src/
    providers/
      credential-provider.interface.ts
      password.provider.ts
      # Phase 4: wallet.provider.ts
      # Phase 6+: oidc-federation.provider.ts
    index.ts
```

## Alternatives Considered

### Switch/case on provider_type in the service layer

Service code checks `if (providerType === 'password') { ... } else if (providerType === 'wallet') { ... }`.

Rejected because: each new provider requires modifying the auth engine. Violates the Open/Closed Principle. Makes the service layer a growing accumulation of credential-specific logic rather than a stable flow.

### Plugin registry pattern with dynamic discovery

Providers register themselves via a plugin system at startup. The auth engine discovers providers from the registry by type string.

Rejected for MVP because: adds runtime complexity and late binding for no benefit when the set of providers is known at build time. Can be layered on top of the interface pattern in Phase 3 if needed.

## Consequences

### Positive

- Auth engine is stable across provider additions
- Each provider is independently testable
- Assurance level (`acr` claim) is a property of `VerifiedIdentity`, naturally propagated without service-layer conditionals
- `PasswordProvider` is a first-class peer of future providers — not a legacy path

### Negative

- Phase 1 password auth is split across two layers (service routes + provider) where it was previously consolidated in the route
- Interface adds one level of indirection for the simplest case

### Neutral

- Standard strategy pattern — well-understood by TypeScript developers

## Related

- [ADR-002: Identifier Abstraction](./002-identifier-abstraction.md)
- [ADR-004: Wallet-Agnostic VC Federation](./004-wallet-agnostic-federation.md)
