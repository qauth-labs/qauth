# @qauth-labs/shared-claim-mappers

The mapper language (ADR-020 fork E, issue #703): what turns an account's data into the claims of
its tokens, and, for the identity-provider mappers (#713), an upstream provider's claim into an
account's attribute. Plain TypeScript with no dependency, so the auth server checks and applies a
mapper with the same functions the admin console checks it with before a call.

A mapper is a document, never code: there are no script mappers. A realm attaches a token mapper to
a client or to a scope of its catalog (the `token_mappers` table), and the auth server's claim step
applies the client's mappers to every token of the client and a scope's only when the scope is
granted.

| Module                    | What                                                                                                  |
| ------------------------- | ----------------------------------------------------------------------------------------------------- |
| `lib/reserved-claims.ts`  | `RESERVED_CLAIMS` and `isReservedClaim`: the claims the server sets itself, which no mapper writes    |
| `lib/claim-path.ts`       | `ClaimPath`, a list of member names, and `readClaimPath`                                              |
| `lib/transforms.ts`       | `CLAIM_TRANSFORMS`, the fixed list of transforms, and `applyClaimTransform`                           |
| `lib/token-mappers.ts`    | The five token mapper types and `checkTokenMapper`, the check at save and again at apply              |
| `lib/apply.ts`            | `applyTokenMappers`, the claims and audiences of one token, and `addMappedClaims`, the only-add merge |
| `lib/upstream-mappers.ts` | The identity-provider mappers (#713): `checkUpstreamClaimMapper`, the defaults, `mapUpstreamClaims`   |

The five token mapper types:

| Type        | Writes                                                                                |
| ----------- | ------------------------------------------------------------------------------------- |
| `attribute` | the account's attribute, a field of the realm's user profile schema, with a transform |
| `role`      | the names of the account's realm roles, or of its roles of one client, as a list      |
| `group`     | the names of the account's groups, as a list                                          |
| `constant`  | one JSON value                                                                        |
| `audience`  | a resource the realm registered and approved, added to the access token's `aud`       |

```ts
import {
  applyTokenMappers,
  checkTokenMapper,
} from '@qauth-labs/shared-claim-mappers';

const check = checkTokenMapper(
  { type: 'role', claim: ['roles'], tokens: ['access_token', 'id_token'] },
  { registeredResources }
);
```

Every rule holds at save and again at apply, so a mapper saved before the reserved list grew, or
naming a resource the realm has since removed, adds nothing. A mapper only adds: a claim the server
set is never replaced, and no mapper output is used to find or match an account.

An identity-provider mapper is `{ claim, attribute, transform? }`: the claim an upstream provider
sent, read at a path, written as the account's attribute, a field of the realm's user profile
schema. It never writes an identifier (`sub`, `email`), a role, a group or a verified flag
(`isReservedAttribute`). `mapUpstreamClaims` runs a provider's mappers over the claims of one
sign-in, with `DEFAULT_UPSTREAM_CLAIM_MAPPERS` for the standard claims none of them names.
