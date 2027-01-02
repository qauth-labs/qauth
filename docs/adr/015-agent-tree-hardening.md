# ADR-015: Authority Tree Hardening — Where a Tree Ends, Who May Act on It, How an Agent Changes Hands

**Status:** Accepted
**Date:** 2026-09-30
**Authors:** QAuth Team

> **Proposed 2026-09-30, accepted 2026-10-11.** _Amended 2026-12-31:_ Decision
> 11, the verified-owner check of Decision 8 and Decision 5's key rule have
> shipped, and do not wait for `AUTHORITY_TREE_ENABLED`. _Amended 2027-01-01:_
> behind that switch, the refresh rule of Decision 2 (#1679) has shipped, and
> Decision 4 at the endpoints that exist (#1673). _Amended 2027-01-02:_ so have a node's
> routes of Decision 3, with Decision 4 at them and the limits of Decision 6 (#1712), what
> introspection returns only to a node (Decision 3, #1724), the
> owner's session routes of Decision 3 (#1713), the one call that ends every session
> (Decisions 1 and 6, Question 12; #1727), what sign-out ends at the edge of a tree
> (Decision 1, Question 1; #1726), Decision 1 (#1711 for a refresh family that
> is revoked, #1725 for a client or an account that is deleted), of Decision 2 the
> cap (#1725) and the repeated refresh (#1729), and Decisions 3, 6, 8 and 10 at the passkey
> approval of an operation on a person's own account (#1665). Nothing else has shipped.
> This record builds
> on [ADR-014](./014-agent-authority-tree.md) as amended 2026-09-30 (PR #419)
> and changes none of its rules. Every other rule sits behind `AUTHORITY_TREE_ENABLED`;
> the approval rules also sit behind `REMOTE_APPROVAL_ENABLED`. With the
> switches off, nothing changes. Every decision here is this record's
> proposal unless it is marked decided. Decision 9 builds on the maintainer's
> decision 10 in ADR-014.
>
> **Amended 2026-10-09** (before any implementation): the maintainer
> decided a rename on 2026-10-08. "Agent Tree" and "agent authority tree" are
> now "Authority Tree", as in ADR-014. The mechanism is generic
> machine-to-machine and process delegation; AI agents are one client class.
> Two switches are renamed with it: `AGENT_TREE_ENABLED` is now
> `AUTHORITY_TREE_ENABLED`, and `AGENT_APPROVAL_ENABLED` is now
> `REMOTE_APPROVAL_ENABLED`. The agent principal, agent types, agent
> identities and every identifier that names an agent keep their names. The
> file name is kept, so links stay stable. No rule changed.
>
> **Amended 2026-10-09, decisions** (before any implementation): the
> maintainer has answered all thirteen parked questions. Questions 6 to 9
> were answered on 2026-10-06, and question 6 is now decision 11. The rest
> were answered on 2026-10-09. Each is marked decided below, with its date.
> Where an answer changes ADR-014's text, the question names the place.
> On 2026-10-09 the maintainer decided that ADR-014, this record and ADR-016
> will be approved together, so ADR-014 was updated that day to match.
> ADR-014 §1 and §11 also carry the 2026-10-06 answers.
>
> **Amended 2026-10-10** (before any implementation): §1, §3 and §7 follow
> ADR-014's amendment of that date. A family with no `tree_id` gains none by
> refresh, an owner may upload a binding's upstream key, and a type's
> registered rights bound an approval as its registered scopes do. §9 now
> says what a transfer does to a binding, and question 8 notes that a resume
> rebinds its root only through the consent screen. No maintainer decision
> changed.
>
> **Amended 2026-10-19**: the maintainer decided that day that
> `REQUIRE_VERIFIED_ACCOUNT` defaults to `true` (ANT-2026-SPEMY9GU; see
> ADR-017's amendment of the same date). Where this record says the flag
> defaults to `false`, read `true`. Decision 8 is unchanged: it holds whatever
> the flag says.
>
> **Amended 2026-10-19, tree id** (before any implementation): a tree's
> identifier is `tree_id`, as ADR-014's amendment of that date records
> (decided 2026-10-11, maintainer). This record had called it `sid`, the
> name OpenID Connect gives the browser session. Every place below that
> meant the tree now says `tree_id`. No rule changed.
>
> **Amended 2026-10-23, decision 8** (before any implementation): the
> maintainer decided that day that an account created through an upstream
> provider is a verified account for owning an agent, while ADR-020 §3's
> switch for that provider is on (question 7). The first slice had left it
> out because no upstream sign-in was designed. ADR-020 has since designed
> one, and it already counts such an account as verified for sign-in.
> Decision 8's table, its reason, its test and the negative consequence now
> say so.
>
> **Amended 2026-11-08, decision 8 and question 13**: 0.2's sign-in asked every
> unverified account for a mailed code, so a deployment that cannot send mail
> left an unverified account no way in. The maintainer decided that accounts
> need a way to be verified other than by email. An operator may now verify
> an account (below). Question 13 was weighed again that day and kept: a
> credential added later does not verify an account. The reason, restated
> without email: a password account is found, reset and claimed by its
> address (ADR-017's unclaimed-account rule). A key added later proves who
> holds the account, but not that the identifier it answers to is theirs.
> Counting it would let someone who registered another person's address add
> a key, pass, and keep the account from the address's owner: account
> pre-hijacking. A refusal now carries one of two reasons, and neither names
> an address.
>
> **Amended 2026-12-03 (#1179):** draft-ietf-oauth-rfc7523bis-11, which §4
> said was in the RFC Editor queue, was published as RFC 10070 in November 2026. §4's reason, the alternatives table and Related now cite the RFC.
> §4 still quotes `-11`, and the quotes have not been compared with the RFC's
> text. No rule changed.
>
> **Amended 2026-12-31** with the maintainer's decision of 2026-12-29 on the
> scope of v0.5, the Authority Tree beta, and for what has shipped since this
> record was accepted (#1663). Each changed place is marked. The `admin/`,
> `helpers/` and `routes/` paths it names are under `apps/auth-server/src/app/`.
>
> - To v0.6, the federation beta: agent transfer (§9), agent-side transmitters
>   (§3, §8, §9) and the live events stream (§3). In v0.5 an agent keeps its
>   owner.
> - To 1.x, outside 1.0: the SCIM read (§3).
> - Checked again against main: five rows of the facts table, and what §1, §2,
>   §3, §5, §6, §8 and §11 say of the code. Every other fact keeps its date.
> - Rules that changed: §2 takes a root's refresh token once more within 60
>   seconds of its rotation, under the same key (#1729). §5 answers a missing
>   proof with `invalid_dpop_proof`. §8 no longer refuses an unverified account
>   a passkey, but that passkey approves no agent's request (#1764). No other
>   rule changed.

## Context

ADR-014 defines the authority tree: a root grant, a ledger, DPoP-bound
nodes, revocation, an agent principal with an owner (§13) and remote
approval (§14). On 2026-09-30 the maintainer decided four of its parked
questions (PR #419). The first draft of that amendment grew ADR-014 to 3308
lines, with fail-closed rules and new questions of its own. The maintainer
never approved them, and the draft was withdrawn.

This record takes each item up again, against ADR-014 as amended and the code
on main. Where it is decision-level and ADR-014 is silent, it is a decision
here. Where it would change a rule ADR-014 states, it is parked, with
ADR-014's rule as the default. Where PR #419 already says it, it is only
referred to: revoke-all and the lock between a mint and the walk are in
[ADR-014 §6](./014-agent-authority-tree.md#6-revocation--by-tree_id-and-by-jti-cascading-with-a-written-window).
The platform side — an agent's public identity on an external platform, its
installations and resources, the pass-through leg, `handle@issuer` and
authorship — is [ADR-016](./016-agent-platform-bindings.md)'s.

### What exists and what this record adds

Verified 2026-09-30 against the working tree at `2c901d4`. _Amended 2026-12-31:_
the marked rows are checked against main on that day.

| Concern                 | Today                                                                                                                                                                                                                  | This record adds                                            |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| End of a refresh family | Revocation by its client, consent withdrawal, reuse detection, a refresh after the user was disabled; client deletion removes the rows by cascade. None touches a tree                                                 | The tree ends with the family (decision 1)                  |
| Refresh audience        | Recomputed from the client's current `audience` column when no `resource` is bound (`apps/auth-server/src/app/routes/oauth/token.ts:1193`, `resolveAudience` at `apps/auth-server/src/app/helpers/client-auth.ts:521`) | Never wider than the code grant issued (decision 2)         |
| Owner routes            | _Amended 2026-12-31:_ The management guard admits the system client and the clients an operator listed (`management_api_access`). The account API has its own audience and guard (`helpers/family-token.ts`).          | Owner routes run that guard; it refuses `tree_id` too (d.3) |
| Client assertions       | _Amended 2026-12-31:_ The issuer is the only `aud`. A `typ` other than none, `JWT` or `client-authentication+jwt` is refused (`authenticateClientAssertion`, `helpers/client-assertion.ts`).                           | The explicit `typ` becomes required for agent types (d.4)   |
| Rate limits             | _Amended 2026-12-31:_ A global 100 per 3600 s per address. `/oauth/token`: 600 a minute per address where an operator's or a developer's client proved itself, 30 otherwise (`helpers/unauthenticated-requests.ts`)    | Each added route names its own limit (decision 6)           |
| Owner's proof           | _Amended 2026-12-31:_ `REQUIRE_VERIFIED_ACCOUNT` defaults to `true`. `user_credentials.is_primary` marks the credential that created the account, and `checkVerifiedOwner` reads it (`helpers/verified-owner.ts`)      | An agent owner needs a verified account (decision 8)        |
| Realm admin             | _Amended 2026-12-31:_ Realm admins, a permission catalog and passkey approvals ship (ADR-019 Decision 7; `ADMIN_PERMISSIONS`, `helpers/admin-permissions.ts`)                                                          | Realm-local admins, through ADR-019 (question 10)           |

## Decision

Every rule below runs only with `AUTHORITY_TREE_ENABLED` on; rules about approval
also need `REMOTE_APPROVAL_ENABLED`. With a switch off, its paths are
byte-for-byte today's. _Amended 2026-12-31:_ the three rules that have shipped
are the exception; they run without the switch. "This family of records" means
ADR-014, this record and any record built on them.

### 1. The end of a root's grant ends its tree

_Proposal (this record)._

**When the refresh family under a tree's root ends, or the root's client is
deleted, the tree ends with it.**

- A family ends when a write leaves it with no live refresh token; a
  rotation's compare-and-set, which inserts the successor, is the exception.
  The rule keys on that write, not on a list of routes, so a later path is
  covered too.
- _Amended 2026-12-31:_ Four paths wrote it on 2026-09-30: RFC 7009 revocation
  by its own client (`routes/oauth/revoke.ts`), consent withdrawal
  (`revokeConsentForUser`, `helpers/consent-management.ts`), reuse detection
  (`rejectRefreshTokenReplay`, `routes/oauth/token.ts`; a lost compare-and-set
  too, since GHSA-c2gj-r6hx-292c), and a refresh after the user was disabled
  (`handleRefreshToken`, the same file). There are more now, among them
  sign-out, ended sessions, a changed password, a disabled account and a
  replayed code; #1711 lists them. The rule keys on the write, so it covers
  each.
- The walk runs inside that write's transaction, under ADR-014 §6's lock.
  Denylist writes follow the commit, under §6's 503-and-repair rule.
- _Amended 2027-01-02 (#1711):_ The write is a trigger's, so that no path can miss
  it: `refresh_tokens_end_tree_at_commit` (migration 0155), a constraint trigger
  deferred to the commit, when a rotation has stored its successor. It ends the tree
  as `system`, for the reason the family was revoked for. "Live" is a token that is
  neither revoked nor expired. A token without a `tree_id` in a tree's family, which
  only a process of an earlier release writes, does not keep the tree alive and is
  revoked with it. Two paths answer 503: RFC 7009 revocation and a consent its
  person withdraws. An admin's call is answered by what it committed, and
  like every other path it leaves the denylist to the repair job.
- _Amended 2027-01-02 (#1736):_ An admin who withdraws a person's consent ends the
  tree by name, in the same transaction and before the trigger does, so its record
  says `admin:<id>`, and for an agent with the person's delegated token
  `client:<client_id>`. As `system` it read like the person's own withdrawal, and the
  `session-revoked` of it would say that the person did it.
- Deleting a client (`apps/auth-server/src/app/routes/clients/index.ts:645`)
  writes no revocation: foreign keys delete its refresh tokens and consents
  (`libs/infra/db/src/lib/schema/tokens.ts:169`,
  `libs/infra/db/src/lib/schema/consents.ts:29`). So the route walks every
  live tree and node of that client in the delete's transaction, and a failed
  walk rolls the delete back. A developer-owned DCR client may assert
  `is_agent` (`apps/auth-server/src/app/routes/oauth/register.ts:143-146`).
- _Amended 2027-01-02 (#1725):_ That walk is a trigger's too, before the row of the client
  goes (migration 0158), so the admin API, the realm-file import, the developer API and a
  statement by hand all make it. A suspended client ends its nodes as a deleted one does,
  and a deleted account its live trees. Each end is `system`'s, for `client_deleted`,
  `client_suspended` or `account_deleted`. The trigger runs when its row is locked already,
  so the writers take the token lock of the client, or of the person, before that. The
  denylist is the repair job's. While the realm itself is deleted nothing is walked: its
  ledger goes with it. A mint that starts a node or a tree takes the client's token lock
  shared and reads the client again under it, so one that was under way is either walked or
  refused.

**At the edge of a tree.** ADR-014 decision 1 spares at sign-out only a
family that carries a `tree_id`, so sign-out still ends an agent client's family
whose `tree_id` is NULL (question 11, decided). Sign-out also ends a `tree_id` family
whose CIMD client has stopped declaring `is_agent` (question 1, decided).
Revoke-all also reaches what would become a tree next:

- every live refresh family of an agent client with no `tree_id`, which gains
  none by refresh (ADR-014 §1) but whose tokens can still start a tree by
  exchange;
- a code issued before the revoke-all: its redemption is refused
  (`invalid_grant`).

The maintainer asked for "a separate method that revokes all agents"
(ADR-014 decision 1). A family whose tokens can still start a tree by
exchange is an agent's.

**Why.** Without the walk, a tree whose grant has ended runs until the root's
last access token expires, and the ledger shows it live. A deleted client's
tokens still verify, since `requireJwt` never looks the client up. RFC 7009
§2.1 lets revocation reach "related tokens and the underlying authorization
grant"; this is that cascade, run from the grant's side.

### 2. A tree only shrinks after consent

_Proposal (this record)._

**A refresh never widens a tree, a lowered cap cuts it, and a refused
renewal ends a node instead of narrowing it.**

- **Refresh.** Today an operator who widens a client's `audience` column
  widens every live root at its next refresh; from P1b the `spawn_allowlist`
  enrichment of ADR-014 §11 (_Amended 2027-01-01:_ #1687 built it) would too. So the code grant stores the `aud` it
  issued on the `refresh_tokens` row. A refresh issues at most that set,
  intersected with what the columns give now. RFC 8707 §2.2 allows "the
  originally granted ... or a subset thereof". A widening waits for the next
  consent. _Amended 2026-12-31:_ A root's refresh token that was rotated at
  most 60 seconds ago is taken once more, under the same key and only while its
  successor was never used (#1729). It is not a replay. Without this, a lost
  answer would end the tree as theft.
- _Amended 2027-01-02 (#1729):_ The repeat is built. What the record left open:
  - It is a refresh of the live token that replaced the presented one, with every
    check, the scopes and the resources of that. The 60 seconds count from the first
    rotation, however often it is repeated, to when the request came.
  - "Never used" is what QAuth knows: the live refresh token was not rotated, and
    no token was made from the access token it came with. A call of a resource with
    that access token is not seen.
  - The same key is the one the first request proved, whether the refresh token is
    bound to it or not. A request without a proof never repeats one.
  - The unused access token is revoked by itself, with the reason `refresh_repeated`.
    ADR-014 §6's walk does not run: the token is of the root's node, so it would end
    the tree. That reason ends no node, and no read takes it for one.
  - A rotation stores the `jti` of its access token beside the new refresh token
    (migration 0156), since two rotations may be of one second and the ledger alone
    cannot say which row is whose. One by an earlier release stores none, and its
    repeat is a replay.
  - A request that loses the race for the token is judged by the same rule. So a first
    request that is still under way when its repeat was answered is a repeat too, or a
    replay once that answer was used. A client sends one request at a time.
- **Cap.** _Amended 2026-12-31:_ The admin API, the realm-file import and the
  seed command write `max_agent_mode` and `is_agent`
  (`admin/clients/fields.ts`; `applyPlan`, `admin/imports/apply.ts`;
  `runSeedProcess`, `helpers/seed-oauth-clients-command.ts`). A write
  that lowers the cap, or clears `is_agent`, revokes by the §6 walk every
  live node of that type above the new cap, whichever of them made it (#1725).
  The per-mint check stays; alone, it leaves an over-cap node working for
  up to one lifetime. _Amended 2027-01-02 (#1725):_ Built as a trigger of the database
  (migration 0158). "Above the cap" is read from what a node holds: the scopes of its live
  tokens, and for the root those of its refresh token too, which gives them again at the
  next refresh. A client that is no agent has no cap. For a client whose metadata document
  declares `is_agent`, the document's change ends nothing, and its `max_agent_mode` alone
  is the cap. The reason is `agent_mode_lowered`.
- **Renewal.** A renewal is refused when QAuth answers with an OAuth error,
  except `use_dpop_nonce` (RFC 9449 §8). A 429 or a 5xx is not a refusal
  (decision 6); the node runs to `exp` while the broker retries.
- A refused re-spawn ends the node: the broker revokes its subtree and stops
  signing for its key. A refused root refresh ends the tree: the broker
  revokes the `tree_id`.
- The broker never retries narrower, though the refresh grant allows it
  (`token.ts:1083`). A refused renewal is never a §14 request. The next login
  roots a new tree under the current ceiling, through a consent.

**Why.** ADR-014's invariant bounds every token by the human's consent. An
operator's change after that consent is not consent, and a narrower tree is a
shape no consent screen showed. GHSA-6fcx-34r3-24v4 stopped an agent-mode
downgrade at the next mint; the walk stops it at once.

### 3. Owner routes run the management guard

_Proposal (this record)._

**Every owner-facing route in this family runs the management guard, which
refuses every tree token: root, node or leaf.**

- _Amended 2026-12-31:_ The owner routes are on the account API, so "the
  management guard" in this record means that API's guard: `accountOperation`
  (`helpers/account-operation-guard.ts`) over `requireFamilyToken`
  (`helpers/family-token.ts`). It is never `requireJwt` alone, which admits any
  live token with the owner as `sub`. Every owner route declares that it refuses
  an act chain, so the guard refuses a token with `act`. With the switch on, it
  refuses `tree_id` too. The rule is the same.
- Each route touches only rows whose `user_id` or `owner_user_id` is the
  token's `sub`. Accepting a transfer is the one exception (decision 9).
- The routes (_Amended 2026-12-31:_ a part that moved carries its version): the
  session reads and events stream (the live stream: v0.6); the owner leg of the
  two identifier revocation routes; revoke-all and revoke-by-agent; writes to
  agents, bindings (an upstream identity's key among them, ADR-014 §13) and
  transmitters (v0.6); transfer offers (v0.6); ending a window,
  removing a block, registering a channel, or a passkey under ADR-017
  Decision 8's binding rule; the SCIM read (1.x); and the
  owner settings ADR-016 adds. No tree token ever authenticates the approval
  page.
- _Amended 2026-12-31:_ The owner's routes are on the account API and a node's
  under `/agent/<version>/…`, so each path has one kind of caller and refuses
  the other (#1712, #1713). A node's request uses the `DPoP` scheme, with its
  client authentication in the body: an assertion under decision 4, never a
  secret (question 2).
- _Amended 2027-01-02 (#1665):_ filing, reading and withdrawing a passkey approval of
  an operation on the person's own account are owner's routes of the account API too.
  Each touches only what the token's `sub` filed. Approving and declining are no route
  of it: they are on the approval page, which takes a browser session and no token.

**Ancestors' `jkt` and `scope` reach the owner through the portal route.**
ADR-014 §2 returns them only to the owner's portal and to a node of the same
tree. _Amended 2026-12-31:_ That portal is the account console, which reads the
tree from the account API; introspection returns them only to a node.
Introspection authenticates a client, by secret or assertion
(`authenticateClientRequest`, `helpers/client-authentication.ts`), and names no
user. This narrows no caller §2 names.

**Why.** A tree token is the agent's, and T6 says a model's restraint is no
gate. An agent that could list, revoke or re-register its owner's trees could
undo the owner's control from inside its own ceiling.

### 4. Agent types authenticate by a strict client assertion

_Proposal (this record)._

**An agent type's client assertion names QAuth's issuer as its sole `aud`
and carries `typ: client-authentication+jwt`.**

- An agent type is an agent client with an operator-set `max_agent_mode`,
  which only the seed manifest writes, or, once the realm file and the admin
  API carry it, a security operation (ADR-019 Decision 7). Any other
  assertion from one is
  `invalid_client`, audited.
- The rule holds at `/oauth/token`, at the node leg of the identifier API
  (§6) and at the CIBA backchannel endpoint (§14), where it binds every
  client. Every other client follows the `aud` part of this rule at `/oauth/token` since 2026-10-11 ([ADR-011 §7](./011-enterprise-managed-authorization.md#7-private_key_jwt-384--additive-no-flag)). The explicit `typ` and the short life stay specific to agent types.
- An agent type never authenticates by client secret (question 2, decided
  2026-10-09).

**Why.** RFC 10070 sets the rule. It was published in November 2026 from
draft-ietf-oauth-rfc7523bis-11, and this record quotes `-11`. `-11` §4, item
(b): for client authentication, `aud` "MUST use the issuer identifier ... as
its sole value"; the token endpoint URL "MUST NOT be used". Two departures
are deliberate:

- The same section calls rejecting untyped assertions NOT RECOMMENDED. The
  broker is an agent type's only presenter and always types, and the type
  separates the assertion from the other JWTs the box signs (ADR-014 §4).
- CIBA Core 1.0 §7.1 says the OP MUST accept its issuer, token endpoint URL
  or backchannel endpoint URL. QAuth's CIBA endpoint follows the newer rule.

### 5. A bound subject is exchanged only under its own key until GATE 3d

_Proposal (this record)._

**From P1a until P1b's GATE 3d is live, an exchange whose subject token
carries `cnf` is refused unless its DPoP proof is under that `cnf.jkt`.**

- ADR-014 §4 already says a `cnf` subject cannot be exchanged to a new key
  without a spawn assertion; GATE 3d enforces it in P1b. P1a mints `cnf`
  first, so between the phases a captured bound token could be exchanged
  under any key, or none: T1's splice.
- _Amended 2026-12-31:_ Shipped with DPoP (`handleTokenExchange`,
  `routes/oauth/token.ts`). A proof under another key is `invalid_request`
  (RFC 8693 §2.2.2). No proof is `invalid_dpop_proof`, which tells the client
  what to send. A same-key narrow still works.
- The cost is no spawn to a new key until P1b. A deployment ships 1a and 1b
  together, or runs P1a with narrows only.
- _Amended 2027-01-01 (#1694):_ GATE 3d is live behind `AUTHORITY_TREE_ENABLED`. An
  exchange under another key takes the spawn assertion of ADR-014 §4. Without one,
  and always while the switch is off, this rule holds as it is.

### 6. Every added route names its own rate limit; a 429 is never a grant

_Proposal (this record)._

**Each route this family adds names its own limit, in the phase that lands
it. A 429 mints, grants and revokes nothing.**

- The limit is per address before authentication, plus a per-client,
  per-`tree_id` or per-transmitter limit where the handler knows its caller. No
  added route falls back to the global 100 per 3600 s per address
  (`libs/server/config/src/lib/schemas/rate-limit.ts:20-25`).
- _Amended 2026-12-31:_ At `/oauth/token`, a client that proved itself has 600
  requests a minute for an address. Refused and unproven requests have 30 in a
  production realm; a public client and one that registered itself count as
  unproven (`createUnauthenticatedRequests`,
  `helpers/unauthenticated-requests.ts`). Every renewal, narrow and CIBA poll
  from one address shares them. No existing limit is raised for agents.
- _Amended 2027-01-02 (#1712):_ each of a node's two routes takes 60 requests a minute
  from an address, whoever sends them, and 30 from the nodes of one client in one tree.
- _Amended 2027-01-02 (#1713):_ the owner's five routes name none of their own. They
  count with the other calls of the person's sign-in at the account API, 100 an hour by
  default, and never by address alone. So an owner who used them up waits, or signs in
  anew, to end one session; revoke-all (#1727) stays exempt.
- _Amended 2027-01-02 (#1727):_ revoke-all is exempt for a person's own token of the
  account API. Every other call, an agent's among them, counts with the others of that
  API. The calls of one person wait for each other before they take a connection, and
  those that wait share one end, so that no limit does not mean the whole pool.
- _Amended 2027-01-02 (#1665):_ the three routes of a person's passkey approval have counts
  of their own: 1000 calls a minute from an address for each, and for each person 60 filings
  an hour, 120 reads and 30 withdrawals a minute. The page has the limit of the
  authorization endpoint.
- A 429 is not a refusal (decision 2), an approval or a revocation. The
  broker honours `Retry-After`; a revocation answered 429 is retried, within
  ADR-014's one-lifetime window.
- Revoke-all is exempt: no per-address limit, and no 429 to an owner's
  call. An emergency stop must not wait (ADR-014 decision 1).
- The CIBA acknowledgement always carries `interval`. Without it the client
  polls every 5 s (CIBA Core 1.0 §7.3), and ADR-014's three pending requests
  would poll 36 times a minute. _Amended 2026-12-31:_ That is above the 30, but
  not above the 600 of a client that proved itself; the rule stays. A faster
  poll gets `slow_down` (§11).
- The limiter fails closed on a store outage today (`skipOnError` false,
  `apps/auth-server/src/app/helpers/pending-authorization.ts:62`), and added
  routes keep that. Per-address limits see the real caller only when
  `TRUST_PROXY` names the proxy (GHSA-4pqf-fmj4-wjgx).

**Why.** A broker that read a 429 as "revoked" would tear down live work; one
that read it as "allowed" would act without a token.

### 7. What an approval can lift

_Proposal (this record)._

**An approval never lifts the type's mode cap, the node's audience or the
bearer-leaf election.**

- ADR-014 §14 already keeps `agent:request` and the budget out of reach.
- The backchannel endpoint refuses, before filing or notifying anyone, a
  delta with an `agent:*` mode above the node type's `max_agent_mode`
  (`invalid_scope`), a resource outside the requesting node token's `aud`
  (`invalid_request`), or a resource listed in `AGENT_BEARER_LEAF_RESOURCES`
  (`invalid_request`). These are CIBA Core 1.0 §13 codes.
- An elevation is always key-bound (§14, step 5), and RFC 9449 §7.2 makes a
  listed resource reject a bound token sent as Bearer.
- The checks run again at every elevation mint, so a lowered cap ends an open
  window at its next renewal.
- §14's step 1 lists refusals by GATE 4a, §5, the STS and mcp-guard. A
  GATE 4d refusal is final (question 4). Some refusals lead to requests this
  rule refuses: a mode above the cap, which 4a refuses first, and a listed
  mcp-guard resource. Beyond `agent:request` and a type's registered scopes
  and rights, ADR-014 does not say what an approval may carry, so this is a
  new fail-closed rule. A window renews by a matched CIBA request (question
  5). What the STS lets an approval open is ADR-016's.

**Why.** The operator's mode cap is a ceiling the owner's consent sits
under, and a passkey tap is not an operator change. An elevation outside the
node's audience would reach a resource the root consent never showed.

### 8. An agent owner is a verified account

_Decided 2026-10-06 (maintainer), with question 7. Amended 2026-10-23
(maintainer): an upstream account counts._

**Unless the user's account is verified, QAuth refuses, audited:**

- creating an agent, or accepting one by transfer (_Amended 2026-12-31:_ in
  v0.6);
- rooting a tree in an agent, at ADR-014 §13's owner check;
- binding an agent to a platform;
- _Amended 2026-12-31:_ registering an agent-side transmitter (in v0.6) or an
  approval channel. A passkey may be registered, but it approves no agent's
  request while the account is not verified (#1764);
- _Amended 2027-01-02 (#1665):_ filing a passkey approval of an operation on the
  person's own account, and answering one. That includes declining it: an account
  whose owner is not proved decides nothing here. It can still withdraw one.

**An account is verified when its primary identity is proved.** The primary
identity is the credential that created the account. An explicit marker names
it, set at account creation and not movable in 1.0 (question 13). It can be
of any type. An email address is one attribute an account may have. No
account needs one, and no address counts on its own. Each type has its own
proof, as ADR-002 and ADR-003 place it. _Amended 2026-12-31:_ the last column
is checked again; `decideVerifiedOwner`
(`libs/server/federation/src/providers/verified-owner.ts`) applies the table.

| Primary identity (`provider_type`)    | Proved when                                                                                                       | On main, 2026-12-31                                     |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| Password with an address (`password`) | The mailbox code for that address was entered, and `email_verified` is `true` on the credential                   | Yes. The sign-in engine sets it (`address-verifier.ts`) |
| Passkey (`webauthn`)                  | The registration ceremony finished, and QAuth checked the user-verification flag in the signed authenticator data | Yes, behind `WEBAUTHN_ENABLED`                          |
| Wallet presentation (`wallet`)        | QAuth's own verifier accepted the presentation                                                                    | Behind `WALLET_FEDERATION_ENABLED`, on its own seam     |
| Upstream sign-in (`oidc_*`)           | QAuth itself checked the sign-in that created the account, and ADR-020 §3's switch for that provider is on        | Yes, while the provider's switch is on                  |

The rule asks that the identity is proved, not how strongly. Assurance
(`acr`) is another question: the password credential stays `low` (ADR-003),
and this rule does not change that. Only the primary identity counts. If a
later credential could make an account verified, someone who registers an
address they do not control could add a key of their own and pass the check
(question 13).

An operator may also verify an account (amended 2026-11-08). The audited admin
security operation `users.verify` does it, with approval like every security
operation; so does a server-side CLI where no admin API is set up (#1052). The
verification is recorded on the account with the operator who made it, and it
counts beside the table. It is the operator's attestation, so it also claims an
unclaimed account: the first mailbox proof of another person no longer ends it.
It is the way out for a deployment that cannot send mail.

An upstream account's primary identity is the provider's subject identifier,
never an address the provider reports. QAuth checks it itself at the sign-in
that creates the account: the ID token's signature, issuer, audience and
nonce, or, for a plugin with no ID token, its own code exchange and user read
(ADR-020 §4). With the provider's switch off, the account does not count,
whatever verification ADR-020 §3 then asks for: that verification proves an
attribute, not the primary identity.

The rule holds whatever `REQUIRE_VERIFIED_ACCOUNT` says. _Amended 2026-12-31:_
That flag defaults to `true` (`libs/server/config/src/lib/schemas/auth.ts`) and
governs sign-in for password accounts, not the ownership of an agent. How a
later wallet presentation finds the same account is ADR-009's question, and
this record does not change it.

**Why.** The owner is the name on a public profile and the party answerable
for a transmitter's events (ADR-014 §7, §13, T7). An identity nobody proved is
a claim. A password account can be registered by anyone for an address they do
not control, and an offer to that account would reach the squatter. A passkey
or wallet account has no such gap: creating it already proves control of the
key or of the presentation. An upstream account has none either: creating it
proves control of the upstream account. Whoever later takes that account over
can take its agents, but could already sign in as their owner. An operator
who does not trust a provider to keep its accounts turns its switch off.

### 9. A transfer is an offer the named user accepts

_Amended 2026-12-31:_ In v0.6. In v0.5 an agent keeps its owner.

_Proposal (this record), on top of ADR-014 decision 10, which the maintainer
decided on 2026-09-30._

The maintainer's decision: activity before the transfer stays under the
previous owner, and that history is neither rewritten nor removed; from the
transfer, the agent continues under the new owner's name. PR #419 adds that
the transfer revokes the agent's live trees by the §6 walk. The maintainer
did not decide how the moment of transfer is fixed. The rules below are this
record's, not the maintainer's.

**A transfer is an offer until the named user accepts it. The acceptance is
the moment of transfer.**

- The current owner offers the agent, from the portal, to one named user. An
  agent has at most one open offer, and nothing changes until acceptance.
- The owner may withdraw the offer. An unanswered offer lapses; seven days is
  proposed. A withdrawn or lapsed offer can never be accepted. The offer
  route answers the same whatever the named user's state.
- Only the named user accepts, under the guard, as a verified account
  (decisions 3, 8). The acceptance re-checks that the offerer still owns the
  agent.
- The acceptance's own transaction sets `owner_user_id` and cuts every live
  tree of the agent by the §6 walk. What those trees already hold runs out
  within §6's window, as pre-transfer activity under the previous owner.
- The same transaction disables, and keeps, the previous owner's agent-side
  transmitters: a transmitter's owner answers for what it sends (ADR-014 §7).
  Standing blocks stay, since a block only denies.
- Every step is audited. A binding whose `adapter_ref` is not assigned to
  the new owner vends nothing until one assigned to them replaces it
  (ADR-014 §13).

**Why.** The owner is the name on the profile and answers for the agent (T7),
so nobody should become one without accepting. One transaction makes the
moment exact: no tree of the previous owner mints after it, and none of the
new owner's roots before it. There is no freeze (question 9, decided
2026-10-06).

### 10. Approve from a separate device

_Proposal (this record). It began as a Claude reply in the 2026-09-30 review;
the maintainer decided only that a passkey is the one factor (ADR-014
decision 15)._

**The approval page recommends answering from a separate device, and says
why. The same-machine case is a stated residual under T8.**

- The page recommends a phone, directly or through WebAuthn's `hybrid`
  transport (WebAuthn Level 3 §5.8.4). It explains that a platform
  authenticator on the agent's machine is often unlocked by a PIN or a
  password, which a computer-use agent there can type.
- WebAuthn cannot enforce it. Hints "are not requirements, and do not bind
  the user-agent" (§5.8.8), and the reported `authenticatorAttachment` (§5.1)
  is not in the signed client data (§5.8.1).
- RFC 10027 (BCP 247) says cross-device protocols SHOULD NOT be used for
  same-device scenarios (§5), and CIBA not at all (§6.2.2.5). Its §5 lets a
  server block such use when detected; QAuth cannot detect it. A same-device
  approval is a stated deviation.

**Why.** The maintainer rejected TOTP because an agent can fill in a form. A
PIN typed into an operating-system prompt on the agent's machine is the same
weakness. The recommendation is the most the protocol allows.

_Amended 2027-01-02 (#1665):_ the page where a person approves an operation on their
own account carries the recommendation too. A program on that machine could type the
PIN there just as well.

### 11. No consent skip for an agent root

_Decided 2026-10-06 (maintainer), question 6._

**Every new agent root shows the consent screen.**

- _Amended 2026-12-31:_ Shipped: `canSkipConsent` (`helpers/consent.ts`) never
  skips for an agent client, even when a stored consent covers the request. The
  screen is the Interaction API's `consent` step.
- `prompt=none` for an agent root answers `consent_required`.
  _Amended 2026-12-31:_ Shipped too: it asks the same `canSkipConsent` question
  (`helpers/authorization-request.ts`).
- ADR-014 §11 already says so.

**Why.** The screen shows each tree's agent, allowlist, purpose and
persistence. A stored consent does not show them again.

**What it covers** (stated 2026-11-03, #629). "The consent screen" is the
consent of the authorization code flow, wherever QAuth shows it.
_Amended 2026-12-31:_ The `/ui/consent` page is gone, so that is the
Interaction API's `consent` step (#629), which the device authorization grant
reuses and always shows (ADR-020 §3). The rule
does not reach a grant that issues an agent a user's tokens without a QAuth
consent screen. The ID-JAG grant (ADR-011) mints them under the enterprise
IdP's policy, which stands in for per-user consent; a token exchange inside a
tree (RFC 8693) derives from a root whose consent screen the person approved
(ADR-014 §1). Their own gates bound those grants, not this rule.

## Threats

Only threats this record adds or changes. T-numbers are ADR-014's.

| Threat                                                                     | Control                                                   | Residual                                                                 |
| -------------------------------------------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------ |
| A tree outlives its root's grant: consent withdrawn, reuse, client deleted | Decision 1: the walk runs with the write that ends it     | A resource that verifies offline accepts a token to `exp`, §6's window   |
| A tree grows after consent through an operator change                      | Decision 2: stored `aud`, cap walk, no narrower retry     | _Amended 2026-12-31:_ A cap set in the database waits for the next mint  |
| A tree token acts as its owner                                             | Decision 3: guard on every owner route; `tree_id` refused | A stolen portal session is the owner, as today                           |
| An agent type's assertion accepted at an audience it was not minted for    | Decision 4: issuer as sole `aud`, explicit `typ`          | The type's assertion key on the box stays T2's residual, one key per box |
| A captured bound token spliced between P1a and P1b (T1)                    | Decision 5                                                | No spawn to a new key until P1b                                          |
| A 429 read as a grant, or a revocation dropped on a 429                    | Decision 6                                                | Every broker behind one address shares the token limit                   |
| An approval lifts an operator's ceiling (T8)                               | Decision 7                                                | None new: a GATE 4d refusal is final (question 4)                        |
| An agent owned through an identity nobody proved                           | Decision 8                                                | A control lost after the proof (a mailbox, a device) goes unnoticed      |
| An agent handed to a person who never agreed                               | Decision 9                                                | The previous owner's cut tokens run to `exp` after the acceptance        |
| A computer-use agent approves on its own machine with an OS PIN (T8)       | Decision 10: the page recommends a separate device        | Not closed: WebAuthn cannot enforce it                                   |

## Alternatives considered

| Alternative                                                          | Why not                                                                                                 |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Grow ADR-014 again with these rules, as the withdrawn draft did      | 3308 lines of spec-level text; the decisions get lost in it                                             |
| End a tree on a named list of paths                                  | A path added later escapes; keying on "no live refresh token left" covers it                            |
| Leave a lowered cap to the per-mint check                            | The over-cap node keeps working for up to one lifetime after the operator acted                         |
| Let the broker narrow a refused renewal                              | The tree then runs in a shape no consent screen showed                                                  |
| Serve the owner ancestors' `jkt` and `scope` through introspection   | Introspection authenticates a client and names no user                                                  |
| Accept untyped agent-type assertions, as RFC 10070 recommends        | The broker is the only presenter and always types; the type separates the three JWT kinds the box signs |
| A transfer that takes effect when the owner clicks                   | It names a person as an agent's owner without their consent                                             |
| Enforce the separate device by WebAuthn hints or reported attachment | Hints bind nothing, and the reported attachment is not signed                                           |

## Phasing

Each rule lands in the ADR-014 phase that builds what it needs, with the one
test that proves it.

- **1 — P2:** withdrawing consent, replaying a refresh token and deleting the
  client each leave the whole tree inactive at introspection.
- **2 — P0a** (stored `aud`): an audience added after consent is absent from
  the next refresh. **P2** (cap walk): a lowered cap makes over-cap nodes
  inactive before their next renewal. **P1b** (renewal): a re-spawn answered
  `invalid_scope` revokes its subtree.
- **3 — P0a**, then each phase that adds an owner route: a root, a node and a
  leaf token are each refused on the owner's tree read
  (_Amended 2026-12-31:_ on the account API).
- **4 — P0a** at `/oauth/token`, P2 at the node leg, P5 at CIBA: an agent
  type's assertion naming the token endpoint URL, a second audience or no
  `typ` is `invalid_client`.
- **5 — P1a** (_Amended 2026-12-31:_ shipped with DPoP): a `cnf` subject
  exchanged under another key fails `invalid_request`, and without a proof
  `invalid_dpop_proof`.
- **6 — every phase:** each added route but revoke-all has its own limit,
  and a renewal answered 429 mints nothing and ends no node.
- **7 — P5:** a delta above the mode cap, outside the node's `aud` or naming
  a bearer-leaf resource is refused and notifies no one.
- **8 — P0c**, then P3 and P5: whatever `REQUIRE_VERIFIED_ACCOUNT` says, an
  account whose primary identity is not proved cannot create an agent. One
  case per row of decision 8's table that exists, one for an account with
  no email address, and one for an upstream account whose provider's switch
  is off.
- **9 — P2** (_Amended 2026-12-31:_ in v0.6): an unaccepted offer changes
  nothing, and an acceptance cuts every live tree in its own transaction.
- **10 — P5:** the approval page carries the separate-device notice.
- **11 — P2** (_Amended 2026-12-31:_ shipped): a stored consent does not skip
  the screen for an agent root, and `prompt=none` answers `consent_required`.

## Consequences

### Positive

- A tree follows its grant, and the ledger stops showing dead trees as live.
- Nothing an operator does after consent widens a live tree, and no tree
  token acts as its owner on any route this family adds.
- The kill switch reaches agent families with no `tree_id`, whose tokens can
  still start a tree by exchange, and a neighbour cannot rate-limit it away.
- Every agent owner has a proved primary identity and agreed to the role.

### Negative

- _Amended 2026-12-31:_ Every write that ends a refresh family, the client
  delete route and every writer of `max_agent_mode` and `is_agent` gain a ledger
  walk.
- Between P1a and P1b a deployment can narrow but not spawn to a new key.
- An agent whose owner signed up through an upstream provider is only as safe
  as that upstream account, and a transfer takes two people and two steps.
- The separate device is advice; an owner can still approve on the agent's
  own machine.

### Neutral

- _Amended 2026-12-31:_ With the switches off, only the three rules that have
  shipped run. Every other client keeps today's
  client-assertion rule, and no existing rate limit is raised.
- ADR-014 was updated on 2026-10-09 to match questions 1 to 5 and 12. Its
  §1 and §11 also carry the 2026-10-06 answers. Thirteen questions were
  parked below, and the maintainer has decided all of them.

## Decisions parked for the maintainer

Each question carries the default this record proceeds on until the
maintainer decides. As of 2026-10-09 the maintainer has decided every
question below.

1. **Sign-out and a `tree_id` family whose client is no longer an agent.** A
   CIMD client's `is_agent` follows its document at every re-resolution
   (`apps/auth-server/src/app/helpers/client-resolution.ts:134`). Options:
   spare every `tree_id` family; end such a family, and so its tree.
   **Default:** spare it, as ADR-014 decision 1 said; the option would change
   that decision's text. Why ask: the maintainer's words spare agents, and
   this client is no longer one. _Decided 2026-10-09 (maintainer): end it._
   Sign-out ends a `tree_id` family whose CIMD client has stopped declaring
   `is_agent`, and so its tree. ADR-014 decision 1 was updated to match on
   2026-10-09.
2. **Client assertion only for agent types.** Options: an assertion or a
   secret, as ADR-014 §4(e), §9 and T2 allowed; an assertion only. The code
   already refuses a secret from a `private_key_jwt` client
   (`client-auth.ts:183`), so the option is a registration rule.
   **Default:** either; the option would change those three places. Why
   ask: a secret is shared and on disk; an assertion key can be one per box.
   _Decided 2026-10-09 (maintainer): an assertion only._ Agent types
   authenticate by `private_key_jwt`, never by a client secret. ADR-014
   §4(e), §9 and T2 were updated to match on 2026-10-09.
3. **An ID-JAG minted by an agent type.** Its targets are the client's
   `audience` column (`token.ts:1682`), which also sets a root's `aud`
   without `resource`; it carries no `cnf` or `tree_id`. Options: allow; refuse
   at GATE 2 for an agent type. **Default:** allow, as ADR-014's
   [Explicitly out of scope](./014-agent-authority-tree.md#explicitly-out-of-scope)
   said: a `kind: id-jag` row, and the tree ends at the domain boundary. The
   option would change that paragraph. Why ask: a listed target sits in every
   root token, and the assertion leaves the key binding and the walk behind.
   _Decided 2026-10-09 (maintainer): refuse._ In 1.0 an agent type cannot
   mint an ID-JAG; GATE 2 refuses the request. That paragraph was updated to
   match on 2026-10-09.
4. **May an approval lift a type's registered scopes?** ADR-014 §14 step 1
   listed a GATE 4d refusal among those that may lead to a request. Options:
   keep that; make a 4d refusal final. **Default:** step 1 as written; the
   option would change it. Why ask: the registration is the operator's
   ceiling, and the invariant bounds every derived token by it. _Decided
   2026-10-09 (maintainer): a 4d refusal is final._ No approval lifts a
   type's registered scopes. The owner's route to more is ADR-014 decision
   17: raising the agent's root ceiling with a passkey. Step 1 was updated
   to match on 2026-10-09.
5. **How an approval window renews.** §14 step 6 renewed the elevation by a
   token exchange, yet the invariant paragraph says "no exchange derives" an
   elevation, and GATE 4a would refuse the delta. Options: step 6, with the
   renewal a named exception to 4a; a new CIBA request that QAuth matches to
   the open window and resolves with no notification or passkey.
   **Default:** step 6 as written; the option would change it. Why ask:
   every elevation would then come from CIBA. _Decided 2026-10-09
   (maintainer): the CIBA option._ The node renews an open window's
   elevation leaf by a new CIBA request. QAuth matches it to the open window
   and resolves it silently, with no notification or passkey. GATE 4a has no
   exception. The match may reuse the canonical-request hash of ADR-019.
   Step 6 was updated to match on 2026-10-09.
   A matched renewal does not count against `REMOTE_APPROVAL_BUDGET`, and
   QAuth accepts one only in the last 60 seconds of the live leaf (decided
   2026-10-09).
6. **Skipping the consent screen for an agent root.** ADR-014 §11 keeps the
   fast path (`canSkipConsent`,
   `apps/auth-server/src/app/helpers/consent.ts:77`), which `prompt=none`
   also consults since GHSA-46p8-vmjm-2jpq. Options: keep it; no skip for an
   agent client; skip only when a stored consent records the same agent,
   allowlist and purpose. _Decided 2026-10-06 (maintainer): no skip for an
   agent client._ The consent screen always shows when an agent root starts.
   It is now decision 11, and ADR-014 §11 says so (2026-10-09). The default
   was to keep the fast path. Why ask: the screen shows each tree's agent,
   allowlist, purpose and persistence. Decided with 8.
7. **Which proofs count for a verified account.** Options: only a proof
   QAuth performs itself, for the types in decision 8's table; also an
   identity an external issuer asserts, as an upstream OIDC provider would.
   **Default:** QAuth's own only, in the first slice. _Decided 2026-10-06
   (maintainer): the default stands, with the maintainer's rule that an
   account is verified when its primary identity is proved securely, of
   whatever type;
   an email address is an attribute, never the default proof._ Why: an
   assertion shows what the issuer says, not that QAuth saw control, and an
   upstream provider is not built. _Amended 2026-10-23 (maintainer): an
   upstream account counts while ADR-020 §3's switch for its provider is
   on._ ADR-020 (2026-10-10) had already counted it verified for sign-in, and
   the two records disagreed. Both reasons are answered: QAuth checks the
   provider's subject identifier itself at sign-in, as decision 8 says, and
   ADR-020 designs the upstream.
8. **When a root ends.** ADR-014 §1 lets a resume (same `session_id`; for
   example, Claude Code's `--resume` and `--continue`) reuse its root while
   the refresh token lives. §6's
   dead-man switch revokes the root, its `tree_id` and its refresh family when
   the process exits, whenever the walk reaches QAuth. So a resume reuses a
   root only when that walk failed. Options: keep both, read together;
   stricter — never reuse an exited root, end a root on a new `session_id`,
   and from P1a refresh it only under its own DPoP key; looser — a root
   outlives its process. **Default:** keep the merged rules; either option
   changes §1 or §6. _Decided 2026-10-06 (maintainer): keep the merged
   rules._ Why ask: the stricter option closes T2's residual of a
   root refreshed from another host, at a new root on every session reset
   (for example, Claude Code's `/clear`). ADR-014 decision 8, the root-grant
   cadence, was decided there on 2026-10-09: a per-host setting. As input,
   a daemon host has no session start: there the broker's process is the
   root, so a runtime restart keeps it, which asks for a per-host cadence.
   _Amended 2026-10-10:_ a resumed process binds to the reused root only
   after the person approves that root's consent screen again (ADR-014 §1);
   the root, its `tree_id` and its refresh family are still reused. The decision
   is unchanged.
9. **Freezing an agent during a transfer.** Options: no freeze; freeze the
   agent after the acceptance until its cut trees' last token expires,
   including the vended credential's lifetime after their last vend (an hour
   on one git host, as an example). **Default:** no freeze;
   the moment is the acceptance. _Decided 2026-10-06 (maintainer): no
   freeze._ Why ask: a freeze keeps the two owners'
   activity apart, at up to that lifetime in which neither can use the agent.
10. **Realm-admin powers.** ADR-014 gives a realm admin revoke-by-agent (§13,
    P2), the view the public profile withholds (§13), and disabling a
    transmitter (decision 11). QAuth has no such role: `users` has no role
    column
    ([ADR-012 §4](./012-dynamic-client-ownership.md#4-the-developer-scoped-predicate-is-never-widened)),
    and no code reads the `roles` and `user_roles` tables
    (`libs/infra/db/src/lib/schema/roles.ts:18`, `:45`). Options: these
    powers for a future role; the owner's alone for good. **Default:**
    ADR-014's text stands, but no route checks for an admin until a role
    exists, so each power is the owner's alone. Why: a power with no holder
    is a check nobody can pass. _Decided 2026-10-09 (maintainer):_ the
    powers go to realm-local admins, through the permission catalog of
    ADR-019. Revoke-by-agent and disabling a
    transmitter need `qauth:admin:security` and a passkey approval per operation.
    The view the public profile withholds needs `qauth:admin:read`.
11. **Sign-out and an agent client's family with no `tree_id` yet.** Options:
    end it, as ADR-014 decision 1's text does; spare it, as "agents survive
    the browser logout" reads. **Default:** end it; the option would change
    that text. Why ask: decision 1 here treats that family as an agent's.
    _Decided 2026-10-09 (maintainer): end it, the default._ Sign-out ends an
    agent client's refresh family that has no `tree_id`, as ADR-014 decision 1's
    text already says.
12. **Revoke-all and a subject with no `tree_id` issued before it.** Options: keep
    ADR-014 §1, where the exchange starts a new tree; refuse the exchange.
    **Default:** §1 as written; the option would change it. Why ask:
    revoke-all cannot reach such a token, which has no ledger row.
    _Decided 2026-10-09 (maintainer): refuse._ A subject token with no
    `tree_id` whose `iat` is earlier than the user's last revoke-all is
    refused. That time is a per-user timestamp in Postgres, cached in
    Redis. ADR-014 §1 was updated to match on 2026-10-09.
13. **Which credential is the primary identity.** Decision 8 took the
    credential that created the account, the user's oldest
    `user_credentials` row, and added no column. Options: that; an explicit
    marker the user may move to another proved credential; any proved
    credential makes the account verified. **Default:** the oldest row, no
    marker. Why ask: an explicit marker needs a migration and a rule for
    moving it. The last option lets someone who registers an address they
    do not control add a key of their own and pass the check. _Decided
    2026-10-09 (maintainer): an explicit marker._ It is set at account
    creation and cannot move in 1.0. Decision 8 says so. _Weighed again
    2026-11-08 (maintainer): kept._ A later key proves the account's holder,
    not the identifier a password account answers to; counting it reopens
    account pre-hijacking against ADR-017's unclaimed-account rule.

## Related

- [ADR-014](./014-agent-authority-tree.md) as amended 2026-09-30 (PR #419);
  [ADR-016](./016-agent-platform-bindings.md), the platform side;
  [ADR-012](./012-dynamic-client-ownership.md), developer-owned clients and
  the missing operator role; [ADR-011](./011-enterprise-managed-authorization.md),
  ID-JAG and `private_key_jwt`; [ADR-002](./002-identifier-abstraction.md),
  email as a credential.
- Published advisories: GHSA-c863-7xrr-ww9v, GHSA-c2gj-r6hx-292c,
  GHSA-6fcx-34r3-24v4, GHSA-46p8-vmjm-2jpq, GHSA-4pqf-fmj4-wjgx.
- [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html)
  · [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html)
  · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)
  · [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html)
  · [RFC 10027](https://www.rfc-editor.org/rfc/rfc10027.html)
  · [CIBA Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
  · [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
