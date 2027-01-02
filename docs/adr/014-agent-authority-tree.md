# ADR-014: Authority Tree — Session-Rooted, Sender-Constrained Delegation

**Status:** Accepted
**Date:** 2026-09-21
**Authors:** QAuth Team

> **Proposed 2026-09-21, accepted 2026-10-11.** Of what this record adds, these
> exist: the switch and its readiness report for operators (#1660) and, behind
> the switch, `tree_id` (§1, #1679), the ledger's rows (§2, #1686), what
> introspection says of them (§2, §6, #1690) and what it tells a node of the tree alone
> (§2, #1724), the `authorization_details` of a
> root (§5, §11, #1695) within its type's `registered_rights` (§5, #1701), an
> agent type's strict assertion and its grants (§1, §4(e), #1673), the DPoP key
> its tokens are bound to, with the leaf that is not
> (§3, #1691), how long its tokens live (§6, #1703), the agent types it may start in
> its root's `aud` and on the consent step (§11, #1687), the spawn assertion and GATE 3d
> (§4, #1694), the actors of `act` and what an exchange adds to them (§3, §4, #1700), the
> `authorization_details` of a child and of a narrow with GATE 4d's rights half
> (§4(d), §5, #1710), its scope half on the delegation branch (§4(d), #753), the
> cascade of RFC 7009 revocation (§6, #1702), the end of a tree with its root's grant
> (§6, #1711), the end of the nodes of a client that is deleted, suspended or lowered
> (§6, #1725), a node's own revocation by `jti` and `tree_id` (§6, #1712), the routes
> by which the person reads their trees and ends one (§6, §7, #1713) or all of them at once
> (§1, §6, #1727), a sign-out that leaves them alone (decision 1, #1726), the agent of
> the person's own that a tree roots in (§1, §11, §13, #1696) with the rights of its root
> ceiling (§5, §11, §13, #1705), the end of every tree of one agent, by its owner or an
> admin (§13, #1704), and the deletion of an account with its agents (§13, #1715). The table
> for the
> action events of §7 and the setting of who may report them are there too, and nothing
> writes the one or decides by the other yet (#1678). Parts it builds on have shipped: DPoP, client
> assertions at introspection and revocation, passkeys, security-event streams
> and `resource-guard`. Every fork takes the fail-closed option, every new
> surface is inert until an operator provisions
> it, and the whole record sits behind `AUTHORITY_TREE_ENABLED` (default `false`,
> [Decision](#decision)), so a default deployment's behaviour is byte-for-byte
> unchanged by this record. No existing token-exchange gate is loosened. With
> the flag on, two gates reach the delegation branch: GATE 4d, whose scope half
> the ID-JAG branch already runs without the flag (§4(d)), and GATE 3d, on
> every exchange whose subject token carries `cnf`, with its ledger check on
> every exchange (§4). The composition rule for OS-level authority managers
> (§10) is a proposal into their open questions, not a description of what
> any such manager does. Vitrin is its one worked example, read as of
> 2026-09-21, in the last block of that rule's section.
>
> **Amended 2026-09-22** (before any implementation): a durable agent
> principal with an owner (§13), agent-transmitted action events and the
> members that name the agent and the model it reports (§7), and a
> provenance convention for commits (§9). Every addition sits behind the same
> switch; the rows it adds — an agent, its bindings, its transmitters — are
> the owner's to create and exist for nobody until an owner creates them,
> the way a client registration is a developer's (ADR-012). QAuth holds the
> identity, the ledger and the log, and nothing about what an agent does
> with its identity elsewhere; those are the owner's own systems, out of
> QAuth's scope and not specified here
> ([Explicitly out of scope](#explicitly-out-of-scope)).
>
> **Amended 2026-09-24** (before any implementation): remote approval (§14)
> — a refused request the owner approves from a phone with a passkey, as a
> separate elevation leaf that never widens a token or a tree — with its
> threat, T8, and parked decisions 14–16; a clause in T3 on why an OS-level
> authority manager is listed beside PostgreSQL; and the 2026-09-22 text its
> first commit dropped.
> Remote approval sits behind a second switch, `REMOTE_APPROVAL_ENABLED`.
>
> **Amended 2026-09-30** (before any implementation): the maintainer decided
> four parked questions. Authority trees survive sign-out, and a separate
> revoke-all ends them (decision 1). History keeps the owner of its time, and
> a transfer ends the agent's live trees (decision 10). Five of six lasting
> approval answers are settled (decision 14). A passkey is the only approval
> factor, in every profile (decision 15). Decision 12 stayed open then.
> "Always allow" became decision 17, which the maintainer decided on
> 2026-10-06 (no "always allow"). Four statements are corrected against
> main: GATE 3a already refuses a revoked subject or actor token
> (GHSA-6fcx-34r3-24v4); a refused subject token or spawn assertion
> answers `invalid_request` (RFC 8693 §2.2.2); a loopback redirect URI takes any port (PR #415); and
> draft-ietf-oauth-rfc7523bis-11 is in the RFC Editor queue.
>
> **Amended 2026-10-07** (before any implementation): the record is restated
> for any platform. A git host, an agent harness and an OS-level authority
> manager are examples here, never dependencies. A platform enters through a
> credential adapter (§9, §13). A harness enters through a harness adapter
> (the Harness adapter contract section). An OS-level authority manager is
> served by the composition rule (§10). The platforms and products that
> remain are labelled examples: GitHub, Claude Code, PostgreSQL and vitrin.
> No gate, threshold
> or switch changed. Two `agent_bindings` columns were renamed (§13), the
> third example seed type is now called `worker` (decision 7), and the 300 s
> rule for a manager's leaf became a per-resource cap that an operator sets
> (§6).
>
> **Amended 2026-10-09** (before any implementation): the maintainer
> decided a rename on 2026-10-08. "Agent Authority Tree" is now "Authority
> Tree". The mechanism is generic machine-to-machine and process delegation.
> AI agents are one client class, so the title no longer ends "for AI
> Agents". Two switches are renamed with it: `AGENT_TREE_ENABLED` is now
> `AUTHORITY_TREE_ENABLED`, and `AGENT_APPROVAL_ENABLED` is now
> `REMOTE_APPROVAL_ENABLED`. On 2026-10-09 the maintainer also renamed the
> two approval settings of §14: `AGENT_APPROVAL_EXPIRY` is now
> `REMOTE_APPROVAL_EXPIRY`, and `AGENT_APPROVAL_BUDGET` is now
> `REMOTE_APPROVAL_BUDGET`. The agent principal (§13), the agent client
> type, agent identities and every identifier that names an agent keep their
> names. The file name is kept, so links stay stable. No rule changed; the
> root of a tree is still always a human `sub` (§1). QAuth-defined
> identifiers will carry a version when implemented (ADR-018, a separate PR).
>
> **Amended 2026-10-09, decisions** (before any implementation): the
> maintainer decided parked decisions 2 to 9, 11 to 13 and 16. Each is marked
> decided below, with its date. The seed manifest's example root type is now
> `lead` (decision 7). Decision 17, decided 2026-10-06, is now in the body:
> the agent's root ceiling (§13, §11), no "always allow" (§14) and the portal
> setting (P5). Two 2026-10-06 answers recorded in ADR-015 are written into
> §1 and §11. The DPoP verifier, the WebAuthn provider and `private_key_jwt`
> at revocation and introspection are shared with ADR-017, as its question
> 10 proposed (§2, §3, §14, P1a, P5).
>
> On 2026-10-09 the maintainer also decided that this record, ADR-015 and
> ADR-016 would be approved together, so their answers that change this
> record were written in at once. From
> ADR-015: sign-out ends a `tree_id` family whose CIMD
> client stopped declaring `is_agent` (decision 1; question 1). Agent types
> authenticate by client assertion only (§4(e), §9, T2; question 2). An agent
> type cannot mint an ID-JAG in 1.0; GATE 2 refuses it (Explicitly out of
> scope; question 3). A GATE 4d refusal is final (§14, step 1; question 4). A
> window renews by a CIBA request matched to it, with no exception to GATE 4a
> (§14, step 6; question 5). A subject token with no `tree_id` that is older
> than the user's last revoke-all is refused (§1, §6; question 12). From
> ADR-016: the `Agent:` trailer carries the `agent_id` and `handle@issuer-host`, with a
> version marker (§9; question 5). The maintainer also decided that a renewal
> matched to an open window does not count against `REMOTE_APPROVAL_BUDGET`;
> QAuth accepts one only in the last 60 seconds of the live leaf (§14, step 6).
>
> **Amended 2026-10-10** (before any implementation): fail-closed rules
> added where the record left a choice to the caller. The broker, not the
> registering process, decides a new node's parent and type, and the
> socket's permission model is stated (§12, Harness adapter contract). An
> agent type has registered rights beside its registered scopes, and only
> the grants a tree uses (§1, §5). The root consent shows the root's rights
> (§11). A binding's upstream identity belongs to one owner (§13). The
> broker signs an action event with the reporting node's own key (§7). A
> family with no `tree_id` gains none by refresh (§1). A resume rebinds its root
> only through the consent screen, and only a process under the broker's own
> process joins a host's one root per broker start (§1). The broker resolves
> a caller by a pidfd, on the socket and on the loopback listener alike
> (§12). A token the ledger does not know is refused on every route this
> record adds (§2). The STS sends explicit lists and refuses when an
> upstream read fails (§9), and mints only while the binding's upstream
> identity is assigned to the agent's current owner (§13). A pass-through
> leg's scope is a dangerous scope (§11). No maintainer decision changed.
>
> **Amended 2026-10-19:** GATE 4d's scope check (§4(d)) already runs, flag or no flag, on
> the ID-JAG mint branch of token exchange; [ADR-011](./011-enterprise-managed-authorization.md)
> §3 records that decision. On the delegation branch it still arrives with this switch.
>
> **Amended 2026-10-19, tree id** (before any implementation): the
> maintainer decided on 2026-10-11 that a tree's identifier is `tree_id`.
> The record had called it `sid`, which OpenID Connect and ADR-019 give to
> the browser session on ID and logout tokens, and one name cannot carry
> both. The claim, the introspection member, the ledger and
> `refresh_tokens` columns, the CAEP subject, the identifier API's path
> parameter, the commit trailer and the broker's state file are renamed
> with it (§1). `sid` now appears in this record only for the browser
> session. No rule changed.
>
> **Amended 2026-10-22** (before any implementation): the URIs this record
> defines carry a version, as ADR-018 §5 requires of every QAuth-defined
> identifier. The spawn assertion's token-type identifier (§4), the
> `agent-task` RAR type (§5) and the `agent-action` event type (§7) now end
> in `/v1`. The SCIM extension schema already ends in `1.0` (§13). No rule
> changed.
>
> **Amended 2026-10-24** (before any implementation) with the maintainer's
> decision of that day: before QAuth 1.0.0 every QAuth-defined version is a
> release candidate (ADR-018 §5). The three URIs above now end in
> `/v1-rc.0` and the SCIM extension schema in `1.0-rc.0`. A breaking change
> before 1.0.0 raises the rc number; the release that ships 1.0.0 drops the
> suffix. No rule changed.
>
> **Amended 2026-12-03 (#1179):** draft-ietf-oauth-rfc7523bis-11, which the
> 2026-09-30 amendment above found in the RFC Editor queue, was published as
> RFC 10070 in November 2026. The spawn assertion (§4), the standards
> position and Related now cite the RFC, and the draft's watch-list row
> records it. No rule changed.
>
> **Amended 2026-12-05:** §6 notes what a resource server's cache adds to the
> revocation window, and QAuth's standard for resource servers: local
> verification on reads, introspection cached at most 60 s and never past
> `exp` on writes. No rule of this record changed.
>
> **Amended 2026-12-31 (#1669)** (before any code of the broker): the broker is
> written in Rust (decision 5). The first broker runs on Linux only, on x86-64
> and arm64, with a kernel that has `pidfd_open` and `SO_PEERPIDFD`. macOS and
> Windows are not supported. The two fallbacks of §12 for a kernel without them
> are not built. No other rule changed.
>
> **Amended 2026-12-31, watch list (#1661):** the
> [Watch list](#watch-list) shows the state of that day, and each line says
> whether the [spec pin log](../spec-pin-log.md) has a row for it. The actor
> profile is a working group draft now. draft-liu-oauth-chain-delegation
> expired with no successor, so the trigger to revisit its `delegation_chain`
> claim (§2) did not fire. draft-ietf-oauth-rfc7523bis left the list as RFC 10070.
> The sections still cite the revisions they were written against. No rule
> changed.
>
> **Amended 2026-12-31 (#1662)** (before any implementation): the OAuth working
> group adopted the actor profile on 2026-12-18, as
> draft-ietf-oauth-actor-profile-00. It replaces
> draft-mcguinness-oauth-actor-profile, whose April draft gave this record the
> shape of `act`, and some of its rules differ from that draft. The record now
> says which rules QAuth follows:
>
> 1. The root names its own agent in `act` (§3). The maintainer decided this on
>    2026-12-29.
> 2. A child of the same type leaves `act` as it is, and an exchange by any
>    other client adds an actor (§4, P1b).
> 3. The actors in `act` and the spawns in the ledger are two counts, each at
>    most 4. A node narrows at most 8 times in a row (the invariant, §4,
>    Neutral).
> 4. An actor from before the switch, which has no `iss`, is copied as it is.
>    This is a deviation (§3).
> 5. Inherited actors are copied byte for byte (§3).
> 6. An `actor_token` with an `act` of its own is refused (§4).
> 7. This record is the companion profile that says where the actor of a spawn
>    comes from (§4).
> 8. A guard that cannot check a token's key refuses the token. A verifier that
>    has never heard of DPoP keeps its bound leaf, which is a deviation (T3,
>    §3, §10, P3).
> 9. Each refusal has its error code, and the codes have an order (§4).
> 10. `qauth_delegation.chain` is not `act` in another order (§2).
>
> A retired agent's id and handle are never given to another agent (§13). The
> citations of the profile carry its new section numbers, and
> draft-ietf-wimse-aims and draft-niyikiza-oauth-attenuating-agent-tokens are
> cited at `-01` and `-02`. QAuth does not claim conformance to the profile
> (Standards position).
>
> **Amended 2026-12-31 (#1674)** with the maintainer's decision of 2026-12-29 on
> the scope of v0.5, the Authority Tree beta, and for what has shipped since this
> record was accepted. Each part that moved keeps its text and opens with a note.
>
> - To v0.6, the federation beta: agent-side transmitters (§7, decision 11), the
>   live stream of the tree (§7), the transfer of an agent (§13, decision 10),
>   and the loopback listener with its secret per node and the harness's header
>   hook (§9, §12, Harness adapter contract). P0b and P3 say which of their items
>   move with them.
> - To 1.x, outside 1.0: the decision API (§8), the SCIM projection (§13), and
>   P4 with the PostgreSQL adapter (§9) and the OS-level manager's verifier.
> - Checked again against main: the facts table, and what the first note above,
>   §2, §4, §6, §11, §14, P2, P5 and decision 1 say of the code. `mcp-guard` is
>   now `resource-guard`. Every other code reference keeps its date.
> - Rules that changed: turning the switch off starts no tree and ends each live
>   one at its next refresh (Decision, #1679). A root whose consent is not
>   remembered gets no refresh token, and its tree ends with the root's token
>   (§11, #916).
>
> **Amended 2027-01-01 (#1679):** `tree_id` (§1) is built, behind the switch:
> on the access tokens of the code, refresh and exchange grants and on the
> `refresh_tokens` row (#1672). The ledger (§2) has its table, and nothing
> writes it yet. §1 left one point open: what the client was at the approval
> decides whether a code starts a tree (maintainer, decided 2027-01-01). Once
> the switch is off again (Decision), a refresh token of a tree ends its family
> (`invalid_grant`), and a subject token of one is refused (`invalid_request`).
> No other rule changed.
>
> **Amended 2027-01-01 (#1686):** the ledger's rows (§2) are written, behind the
> switch, by the code, refresh and exchange grants and for an ID-JAG made from a
> token of a tree. What the record left open:
>
> - A mint locks the tree's root row before its parent's (§6 named the parent's
>   alone), so the mints of one tree go one at a time, and two that show it a new
>   key at once make one node. A tree the ledger does not know is refused as a
>   revoked one is.
> - A refresh joins the root's node under whatever key it proves, since the
>   refresh token of a confidential client is bound to no key (§3). A node is
>   joined only by its own `client_id`. An ID-JAG is a leaf of its own under the
>   node of its subject token.
> - `instance_jkt` is the key a request proved, also where the token carries no
>   `cnf`.
>
> The order of every lock on a tree is in
> `apps/auth-server/src/app/helpers/agent-token-ledger.ts`. No other rule changed.
>
> **Amended 2027-01-01 (#1687):** `spawn_allowlist` and the `aud` it gives a root
> (§11) are built, behind the switch. A realm file holds the list, and the seed
> command writes it. What the record left open:
>
> - An entry that names no agent type of the realm at that moment is left out of
>   the `aud` and of the consent step. It stays in the list.
> - A type listed once the consent step is shown waits for the next consent. The
>   authorization code holds the types the step showed, and the code grant gives
>   those of them that are still on the list (ADR-015 Decision 2 for a refresh).
>   (#1714: a list that changed before the person answers asks them again.)
> - A root's `aud`, its resources counted, holds at most the 20 values a consent
>   step shows. A request for more is `invalid_target`.
>
> GATE 3d (§4, #1694) is not built, so nothing reads the list at an exchange. (#1694:
> it is built, and reads it.) What
> bounds who may exchange a token of the tree is its `aud`, and its key (§3): no
> agent exchanges it under a key of its own yet. No other rule changed.
>
> **Amended 2027-01-01 (#1690):** introspection serves the row (§2), behind the
> switch: `jti`, `tree_id`, `token_use`, `act` and `qauth_delegation`, for a token
> with a `tree_id` alone. `authorization_details`, the `agent` of
> `qauth_delegation` and what a node is told of its ancestors come with their own
> parts. A token with a `tree_id` and no row is inactive, as one whose row carries
> `revoked_at` is (§6), for every caller: §2 said so of the answer to a node
> alone. No other rule changed. (#1724: what a node is told of its ancestors is built.)
>
> **Amended 2027-01-01 (#1695):** the `authorization_details` of a root (§5), behind
> the switch, from an agent type alone. The type's limits are complete here:
>
> - A request holds 1 to 8 objects in at most 4096 bytes. An object holds 1 to 32
>   `locations` of at most 512 bytes and 1 to 32 `actions` of at most 128, each
>   once, in printable ASCII without spaces, and both lists or neither. Every
>   object of a request has the same `purpose` and the same `task`.
> - "Printable" leaves out every character of the Unicode category Other, the
>   line separators, every character that is drawn as nothing, such as a variation
>   selector or a Hangul filler, and more than four combining marks in a row. A
>   `purpose` outside NFC is refused, and no string is changed.
> - `session_ref` is a member of a request alone: the asking program's id of its
>   own session, 1 to 128 printable ASCII characters. The consent step shows it as
>   the application's word, and the root's ledger row has it (§2). No token and no
>   answer does.
> - The claim and introspection hold every object, for every audience. §5 filters
>   the claim to the audience (RFC 9396 §9.1), which needs a map from a location
>   to a resource server that nothing holds yet. Until then the audiences of one
>   root learn of each other's locations.
> - The token endpoint takes the parameter on no grant of a tree and refuses it
>   with `invalid_request`. An exchange takes it once a child can ask for a part
>   of its parent's (#1710), and a delegated token carries none until then: a
>   resource server that holds an agent to its details refuses a token of a tree
>   without any.
> - The consent step carries the rights and the agent's words in `agent.tree`. The
>   finish reads the request again and refuses one that the step did not show as
>   it is, with `invalid_authorization_details`. (#1714: it asks the person again.)
>
> `registered_rights` and an agent's `root_ceiling` are not built: until they are,
> the person's approval is the only bound of a root's rights. Grouping the rights
> by adapter, and the rest of the screen of §11, come with their own parts
> (#1714). No other rule changed.
>
> **Amended 2027-01-01 (#1701):** `registered_rights` (§5) is built for a root,
> behind the switch. A realm file holds it, and the seed command writes it. What
> the record left open:
>
> - It is an object by credential adapter, `{ "actions": [...], "locations": [...] }`,
>   with at most 16 adapters and 64 entries a list. An entry without `locations`
>   sets no bound on the places, and one with an empty list allows none. The name
>   of an adapter is not checked: QAuth's core does not know them.
> - One adapter's entry holds the whole of an object, and the entries of two are
>   never put together for one. An object without `actions` asks for nothing.
> - A root is held to it at `/authorize`, before an interaction starts, and again
>   when the person answers. The client is told `invalid_authorization_details`
>   and not which right it was; the event says it, with the reason
>   `outside_registered_rights`.
> - A refresh is not held to it: a root keeps what was approved until its grant
>   ends. A right an operator takes away stops new credentials at the vend (§9,
>   #1716), which is not built.
>
> An agent's `root_ceiling` (§13) and the rights half of GATE 4d at a spawn (§4(d),
> #1710) are not built. No other rule changed.
>
> **Amended 2027-01-01 (#1714):** the consent step of §11 shows the whole ceiling, and
> `/oauth/authorize` takes `qauth_binding_code` (§1), both behind the switch. What the
> record left open:
>
> - `agent.tree` is on the step of every grant that starts a tree, an agent client
>   without a mode among them, and on no other. The device grant starts none.
> - A right is shown under every adapter whose entry holds all of it, as each may give
>   it. Nothing in a token says which one will.
> - An audience an operator changes between the answer and the redemption of the code is
>   in the token, as it is for every client (§11 holds the agents to what was shown).
> - The agents are the entries of `spawn_allowlist` that are agent types now. The client
>   itself is among them only when its list names it; its `aud` names it either way.
> - A binding code is refused before `authorization_details` are read. One sent without
>   a value counts as not sent (RFC 6749 §3.1).
> - A ceiling the step cannot carry whole is refused at the endpoint, before anyone
>   signs in, and at the client's `redirect_uri`: it depends on the client and the
>   request alone. It has the error of what was too much, `invalid_target` or
>   `invalid_scope`.
> - When the person answers, all the step showed of the tree but its end is compared
>   with what is true now, the audience of its tokens among it. A difference grants
>   nothing, and the request is decided again. A right the
>   type may not hold any more is refused, as #1701 has it.
> - The end is the earlier of the session's and the realm's `sso_max_lifespan` from the
>   moment the step is built, and the code carries it: no refresh family ends later
>   than the person read. A realm that changes or removes the limit later changes the
>   family's end as it does every other's, and the last access token runs for its own
>   lifetime.
> - The step says whether the grant continues a tree (§1). Nothing sends it yet (#1759),
>   and the line of the agent itself comes with #1696.
>
> **Amended 2027-01-01 (#1694):** the spawn assertion and GATE 3d (§4) are built,
> behind the switch, with the new error `actor_unauthorized`. What the record left
> open:
>
> - The assertion has the claims §4(b) names and no other. One that it does not know
>   refuses it, `authorization_details` until #1710 reads them. `scope` may be empty,
>   which is none. The signer's clock may be 60 seconds off either way, as a DPoP
>   proof's may.
> - It is refused under the subject token's own key, with a subject token that is bound
>   to no key and beside an `actor_token`. With a bound subject token in no tree, it
>   starts the root of a new one, whose row keeps the receipt.
> - A `spawn_allowlist` counts at the exchange as it does for the `aud` (#1687): it is
>   read then, and both clients must be agent types. The `aud` of a child is not
>   narrowed to the types on its own list: that list is asked when the child starts one.
>   (#1700: it is narrowed to them.)
> - What the key names is asked on every exchange in a tree, with an assertion or
>   without, and so are the two limits. A revoked node is one with any revoked token. A
>   node whose last token has expired is not renewed by an assertion, which is stricter
>   than §4: the parent starts the child again under a new key. An agent whose token is
>   bound to no key needs no assertion, and may come back to its expired node with the
>   key it keeps.
> - A tree has at most `AGENT_TREE_MAX_LIVE_NODES` nodes with a token that is neither
>   revoked nor expired (200 by default, from 1 to 1000), the root's among them. A
>   renewal of a live node is not counted; a node that comes back after it expired is. A
>   token under no key is a node by itself (§2). An ID-JAG is none.
> - The ledger is asked twice: before the policy of the two types, so that every
>   `invalid_request` comes first, and again under the locks when the row is written.
>   The assertion's `jti` is spent last, in that transaction, so a used one is told only
>   when nothing else is wrong.
>
> The `act` of §3 (#1700) is not built: a child of the same type still adds an actor.
> (#1700: it is built, and such a child adds none.) No other rule changed.
>
> **Amended 2027-01-01 (#1703):** the lifetimes of §6 are built, behind the switch:
> `agentAccessTokenLifespan` of the environment policy, and the cap of a resource, which
> an operator lists in `AGENT_RESOURCE_REVOCATION_WINDOWS`. What the record left open:
>
> - An entry is `<resource>` for 300 seconds or `<resource>|<seconds>` for 10 to 900. It
>   is a list of its own beside `AGENT_BEARER_LEAF_RESOURCES`, since a resource with a
>   short window may well take a bound token.
> - **The cap is for every token of a tree that names the resource, and not for a leaf
>   alone** (§6): the resource may accept any with its identifier in `aud`, a node's too. A
>   root that names it is renewed that often, and all that is made of it ends with it.
> - The `aud` that counts is the one the token is signed with, so a resource that a token
>   mapper adds counts as well.
> - The first token of a tree that an exchange starts from an ordinary app's token is
>   capped like a root. An ID-JAG is no access token: it keeps `ID_JAG_ISSUED_LIFETIME`.
> - A shorter lifetime of the realm or the client still wins.
>
> No other rule changed.
>
> **Amended 2027-01-01 (#1700):** the actors of `act` (§3, §4) are built, behind the
> switch: the root names its own agent, an exchange adds another client alone, and an
> `actor_token` with an `act` is refused. What the record left open:
>
> - The narrows in a row are the `narrow` rows from the subject token's own up to the
>   first row of another kind, read along `parent_jti` under the locks of the mint. The
>   ninth is refused before anything is signed, and has no row.
> - The types in the `aud` of a child (§4, "Narrow versus spawn") are held to its own
>   `spawn_allowlist` at every exchange of an agent type but a narrow, one that starts
>   a new tree among them, also from the agent's own token. A type that the request or
>   the spawn assertion names is asked for by name, and is `invalid_target` when the list
>   leaves it out. One that came with the parent's `aud` is left out. The child's own
>   type is always allowed, so that it can narrow its token. So a type that is started
>   two levels down is on the list of each type above it.
> - What is an agent type in an `aud` is decided by the clients of the realm at that
>   moment. Every other value is a resource, which GATE 4b alone bounds.
> - An administrator's chain is told by a `client_id`, or by an `iss` on an actor whose
>   `sub_profile` does not hold `ai_agent` (§3). A chain of more than 16 actors still
>   counts as one.
> - An ID-JAG carries no `act`. Its event and its depth count the actors by the same
>   rule as an access token's.
> - Inherited actors keep the order of their members too, so that an unchanged `act` is
>   the same text.
>
> No other rule changed.
>
> **Amended 2027-01-01 (#1710):** the `authorization_details` of a child and of a narrow
> (§5), and the rights half of GATE 4d (§4(d)), are built, behind the switch. What the
> record left open:
>
> - A child's are read from the spawn assertion alone, and a narrow's from the parameter
>   of the exchange. The parameter beside an assertion is `invalid_request`, and so is one
>   in a request for an ID-JAG. A client that is no agent type names none, as at
>   `/authorize`.
> - A token that is bound to no key goes to another agent without an assertion (#1694). That
>   agent names nothing of it: what its parent never signed would be recorded as the
>   parent's word. It gets a token with none.
> - GATE 4d asks the type that receives a token, and not the one that passes the right on. A
>   parent that lost a right keeps it on its token, and may still name it for a child whose
>   type has it.
> - An object is a part of its parent's when one object of the parent's token holds all
>   its `locations` and all its `actions`. Two are not put together: a child could then
>   pair a place of the one with an action of the other. An object without rights, a
>   `purpose` alone, needs a parent's object too, so a token that holds none passes none on.
> - An exchange that names none gives a token with none. §5 filters a token's details to its
>   audience, and nothing says which location belongs to which one: the caller does, by
>   naming them. So a leaf shows a resource only what was named for it. The tokens of a root
>   still hold every object for every audience (#1695).
> - The parent's details are read from its row in the ledger, before the token is signed. No
>   write changes them, so the locks of §2 add nothing to that read.
> - `caused_by` is the `jti` of the subject token on a spawn. A narrow keeps that of the
>   object it came from, so the leaf of a root has none.
> - A subject token in no tree holds no details, and what an exchange names of it is
>   `invalid_authorization_details`, as for any token that holds none.
> - `spawn_receipt` has the details as the parent signed them, without `caused_by`. The limits
>   of a request (#1695) hold for the claim of the assertion as for the parameter.
> - The client is not told which right was too much. The event `token.request_failed` has the
>   reason, and names no right.
>
> An agent's `root_ceiling` (§13) is not built. No other rule changed.
>
> **Amended 2027-01-01 (#1702):** the walk of §6 is built, behind the switch, with
> `POST /oauth/revoke` as its first caller. What the record left open:
>
> - The walk is one database function, `agent_tree_end`, since the sign-in pages and the
>   admin API end grants too and hold no grant on the ledger. It locks the tree's live
>   refresh tokens, then the root row, which every mint locks first. No child can appear
>   after that, so one read of the tree finds them all, and no order of marking is needed.
> - It marks each row of a node that is not marked yet, those of expired tokens too: a
>   mint asks the root's first row and any row of a node whether it is revoked.
> - The root's node is known by its `node_id`. An end of it, or of a tree named without a
>   node, is the whole tree's.
> - Each walk that marked something is one row of `agent_tree_ends`: what was named, by
>   whom and why, and whether the whole tree ended. It is kept for
>   `AGENT_LEDGER_RETENTION_DAYS`.
> - A node is a key, not a token. So a client that revokes a token it narrowed for itself
>   ends its own node. The agent guide says so.
> - A public client has its `client_id` alone to name itself with, so whoever holds an
>   access token of such an agent can end its tree. An agent type authenticates (§1).
> - The repair job runs every ten seconds on the `api` role, also with the switch off.
>   The 503 covers the write of the denylist alone: with Redis down altogether, the
>   request fails before the walk and ends nothing.
> - A token that carries `tree_id` and has no row goes on the denylist by itself.
>
> Still open: the identifier API and the kill switch, and the `session-revoked` events of
> a tree and a subtree (#1736). (#1712: the node leg of the identifier API is built.
> #1736: the events are.)
>
> **Amended 2027-01-02 (#1712):** the node leg of the identifier API (§6) is built, behind
> the switch: `POST /agent/v1-rc.0/tokens/{jti}/revoke` and
> `POST /agent/v1-rc.0/sessions/{tree_id}/revoke`. The owner's leg is on the account API
> (#1713, ADR-015 Decision 3). What the record left open:
>
> - Every caller is an agent type, by its strict assertion (§4(e)). An agent client without
>   a mode is none, and has `POST /oauth/revoke` alone.
> - Any access token of the node shows which node it is, a leaf too: the proof under its key
>   is what tells the node from a resource server that was sent the leaf. The token needs a
>   row that is not revoked and names the key. It is refused, as at introspection, once its
>   person is disabled or its client was suspended after it was issued.
> - The root is known by its `node_id`, and not by the key of the root's first row (§6 said
>   its `instance_jkt`): a refresh may prove another key (#1686).
> - What is below a node is read along `parent_jti` from the named token, in the realm of the
>   request. A node's place never changes, so the read needs none of the locks of the walk.
> - A `200` is the answer to every node that proved itself. The event `token.revoked` names
>   the person when something ended, and nobody otherwise. `revoked_by` is `node:<node_id>`,
>   and the reason is `node_revocation`.
> - A node that ended itself and was answered `503` gets a `401` when it tries again: it has
>   ended, and the repair job writes the denylist.
> - A caller is told to try again (`503`) while what was used before, or the signing key of
>   its token, cannot be checked. Nothing has ended then, and a `503` of the denylist looks
>   the same.
> - A program at the same address, or an agent of the same type in the tree, can use up a
>   count of ADR-015 Decision 6 and so hold an end off. That is within the one-lifetime
>   window the Decision names, and a node that cannot wait ends itself at `/oauth/revoke`.
> - A proof carries no nonce here. It names the whole URL, so it is good for one id, once.
>
> Still open: the owner's leg and the kill switch. No other rule changed.
>
> **Amended 2027-01-02 (#1713):** the owner's routes are built, behind the switch: the two
> reads of §7 and the owner's leg of the two revocations of §6. They are on the account API,
> so §6's and §7's `/api/agent-sessions…` and `/api/agent-tokens…` are
> `/account/v1-rc.1/agent-sessions…` and `/account/v1-rc.1/agent-tokens…`. What the record
> left open:
>
> - A tree is live while a token of it works or its refresh token gets a new one. It has
>   ended once its root was revoked, and has expired otherwise.
> - A node says what the newest token it was started, renewed or refreshed with holds, not
>   what it narrowed for itself.
> - An end counts the nodes that had not ended before, those whose tokens had expired among
>   them: they get no token again either. An ID-JAG has a node of its own and is counted.
> - The ledger's reason of such an end is `owner_revocation`.
>
> **Amended 2027-01-02 (#1727):** the kill switch is built, behind the switch:
> `POST /account/v1-rc.1/agent-sessions/revoke-all`. What the record left open:
>
> - Its time is `users.agent_sessions_revoked_at`, the later of the server's clock and the
>   database's: the one dates a token, the other a code. Each grant reads it from the account's row,
>   which it loads anyway, so §1's copy in Redis is not made. It is compared with the margin
>   of a second that a disablement has, since `iat` has whole seconds.
> - A grant that starts a tree reads it under the person's token lock, held shared. The call
>   holds that lock alone, so it finds the tree of a grant that came first, and a grant that
>   comes later finds its time.
> - ADR-015 Decision 1 has a code from before refused. So is an agent's device code: its token
>   is in no tree and newer than the call, so an exchange of it would start one.
> - The exchange of a token from before is refused for an ID-JAG too.
> - What it ends is counted as by one end. A refresh family of an agent in no tree is not a
>   tree, and only the event counts it. Its access tokens have no row, so they work until they
>   expire, and start no tree.
> - A call that ended nothing keeps the time and records no event.
>
> **Amended 2027-01-02 (#1711):** a tree ends with its root's refresh family, as ADR-015
> Decision 1 has it. That record says how. Here it settles that the revocation of a tree's
> refresh token by its client ends the tree, as that of the root's access token does.
>
> **Amended 2027-01-02 (#1725):** what an operator takes from a client ends its nodes, as
> ADR-015 Decisions 1 and 2 have it, and that record says how. The walk of §6 is theirs
> unchanged: each node ends with everything below it.
>
> **Amended 2027-01-02 (#1724):** a live node of the introspected token's tree sees the
> `jkt` and the `scope` of each entry of `chain` (§2), behind the switch. What the record
> left open:
>
> - It proves itself as at the node leg of §6: its agent type's strict assertion, one of its
>   access tokens and a proof under that token's key, here in the request to
>   `POST /oauth/introspect`.
> - An agent asks as a node once it sends an access token under the `DPoP` scheme or a
>   `DPoP` proof. It is refused when the two do not hold, before anything is read of the
>   token it asks about. An agent client without a mode is refused too. From a client that
>   is no agent, which has no node, the two headers mean nothing: a resource server's proxy
>   may pass on those of the request it asks about.
> - Which tokens a caller may introspect stays a matter of its client: those issued to its
>   type, and those whose whole `aud` is its client's. About any of them that is of its tree,
>   a node sees the keys and the scopes, whether the token is its own or not.
> - `jkt` is the row's `instance_jkt`, the key the request proved, also where the token
>   carries no `cnf`. It is absent where there was none, and `scope` where the token has none.
>
> No other rule changed.
>
> **Amended 2027-01-02 (#1726):** sign-out spares a tree, as decision 1 has it, at the
> account API's two sign-outs and at the end-session endpoint. What the decision left open:
>
> - Whether a client is an agent is what its row says at the sign-out. A CIMD client's row
>   says what its document did when QAuth last read it, and a sign-out fetches none.
> - A sign-out that an admin makes while acting for the person (ADR-019 Decision 7) is not
>   the person's own, and ends the trees.
>
> **Amended 2027-01-02 (#1736):** the `session-revoked` events of a tree and a subtree (§6)
> are built. What the record left open:
>
> - They are told from the rows of `agent_tree_ends`, since triggers and other roles end
>   trees too: the events and the mark of the row are one transaction. The request that ended
>   something does it after its commit, and a job of the `api` role finds the rest each
>   second. An event has the time of the end, also when it is stored later.
> - In the event store they are `agent.tree_revoked` and `agent.node_revoked`, which every
>   route delivers, webhooks too.
> - A node is named by a token it was started or renewed with, and has an event for each of
>   them that had not expired: a child's `chain` may name either. A token it narrowed for
>   itself has none. They are told however many they are, and an agent decides how often
>   it is renewed: a limit would let one renew its first token, and every child it started
>   with it, out of the signal. Each took a request at the token endpoint, which limits
>   them, and an event of its own. The request that ends the node waits a second at most.
> - `initiating_entity` is `user` for the person, `admin` for an admin and `system` for all
>   else, a client and a node included. A tree that the database ended with its grant has
>   `system` in its row, so there the reason decides: a withdrawn consent is the person's.
>   Whoever else withdraws one for them, an admin or an agent, ends the tree by name,
>   before the database does.
> - A stream gets them by its rules of before: the event it asked for, and the person it
>   added, whom a `jwt_id` is matched on. So it learns that an agent of the person ended,
>   and why, also of one that never called it, and no client is named. The sweep of a
>   stream's subjects waits until the ends of a person's trees are told of.
>
> No other rule changed.
>
> **Amended 2027-01-02 (#1678):** `agent_actions`, `event_audiences` and
> `AGENT_EVENT_WINDOW` (§7) are there. Nothing writes the table or decides by the other
> two before the push endpoint (#1708). What the record left open:
>
> - The signer's key is part of what an event is known by, beside the transmitter and the
>   `jti`. All machines of an agent type are one transmitter and choose their `jti`s apart.
> - A row has `tree_id` and `user_id` beside `agent_id`, all three from the ledger's row of
>   the subject `jti`. The store takes none of them from whoever calls it.
> - A row goes with its tree. In a tree that goes on it is kept for
>   `AGENT_LEDGER_RETENTION_DAYS` after QAuth received it, and so is one that came in the
>   moment its tree was deleted: a report takes no lock, so that none can hold off an end
>   of the tree. When the action happened is the
>   sender's word, so neither the retention nor the order of a list goes by it.
> - The deletion of an account, a client or an agent leaves the rows, as it leaves the
>   ledger's.
> - An entry of `event_audiences` keeps the rules of a registered resource, so none names an
>   API of QAuth. The seed manifest alone sets a list, and refuses it on a public client.
>   An admin can still make a client with one public (#1741), so the endpoint asks that too.
>
> No other rule changed.
>
> **Amended 2027-01-02 (#1696):** a tree roots in an agent that its owner gives access
> (§1, §11, §13), behind the switch. What the record left open:
>
> - Only an agent type sends `agent_id`, once. Beside `authorization_details` it is refused
>   with `invalid_authorization_details` until #1705 holds their rights to the
>   `root_ceiling`. Of the ceiling, the scopes alone are held to so far. (#1705: both are
>   taken together, and the rights are held to too.)
> - Whose the agent is, is asked once the request wants no new sign-in, so that the person
>   who signs in next is the one it is asked of. A request with `prompt=none` is answered
>   before that, alike for every agent.
> - An agent that is unknown, of another realm, another person's or inactive, or whose
>   owner is not a verified account, is one `invalid_request` for the client. The event has
>   the reason. A scope beyond the ceiling is `invalid_scope`.
> - A ceiling without a scope lets no tree root in the agent, not even one that asks for no
>   scope: it is what an agent has that was created without a ceiling.
> - All of it is asked again when the person answers and when the code is redeemed, there
>   under the lock of the agent's row too. What the token endpoint refuses is
>   `invalid_grant`, or `invalid_scope` for the ceiling, and the code is spent. An agent
>   that has another name or picture by the time of the answer is shown again.
> - The screen says "owned by you" and names no owner, since nobody else gets to it. The
>   handle stands beside the name, which two agents may share.
> - The picture on the screen is not at the path of §13, which is not built (#1666) and is
>   404 for a private agent. It is at `/interaction/v1-rc.0/agent/{id}/avatar/{sha256}`,
>   for every agent, as a client's logo is.
> - The agent's id, handle and name are in the step's `params`, which whoever holds the
>   interaction's id can read: a page without script names the agent too.
> - An agent deactivated later starts no new tree, and its live ones go on until #1704.
>
> **Amended 2027-01-02 (#1705):** the rights of an agent's `root_ceiling` bound a root that
> names it (§5, §11, §13), behind the switch. What the record left open:
>
> - One credential adapter holds the whole of an object in both bounds, the type's
>   `registered_rights` and the agent's ceiling. Where each holds it for another adapter the
>   request is refused, since neither adapter may give it. The consent step shows a right
>   under the adapters that hold it in both.
> - The ceiling's rights are asked wherever its scopes are (#1696): after the sign-in and
>   before the step, when the person answers, and when the code is redeemed. So the code of a
>   root that names an agent gives no token for a right that left either bound since the
>   answer. The ceiling is read a last time under the lock of the agent's row, and the
>   registered rights once, as the redemption begins. The code of a root that names no agent
>   is not asked again, as #1701 has it.
> - The client is told `invalid_authorization_details` and not which right it was. The events
>   `authorization.failed`, `consent.denied` and `token.request_failed` say it, with the
>   reason `outside_root_ceiling`, or `outside_registered_rights` where the type alone may not
>   hold it any more.
> - A ceiling that holds a right for other adapters than the step showed grants nothing, and
>   the person is asked again, as #1714 has it for every change of the tree.
> - A refresh and an exchange read no ceiling: a live tree keeps what was approved, whether
>   the ceiling is lowered or raised.
> - No token says for which adapter a right was approved. The vend (§9, #1716), which is not
>   built, has to know it for a tree that roots in an agent: an adapter that the type is
>   registered for and the ceiling does not name may not give the right.
>
> **Amended 2027-01-02 (#1704):** every live tree of one agent ends with one call (§13),
> behind the switch. What the record left open:
>
> - §13's `POST /api/agents/{id}/revoke` is two routes, since each API has one kind of
>   caller: `POST /account/v1-rc.1/agents/{agentId}/revoke` for the owner, and the security
>   operation `agents.revoke` of the admin API for an admin of the realm, as question 10 of
>   ADR-015 decided. Both, and the deactivation of an agent, run one function,
>   `endAgentAuthority`. Whatever else comes to give an agent access is ended there.
> - Deactivating an agent ends its live trees as well: "roots no new tree" alone would leave
>   it at work. A reactivation brings none back.
> - An authorization code for the agent that nobody redeemed is spent with them. It is an
>   approval from before the call, and would start a tree after it.
> - The locks go from the agent's row to the codes, the owner's token lock, those of the
>   clients whose trees root in the agent, and then the trees by `tree_id`. The issue of a
>   code for the agent and its redemption lock the agent's row first. So each is found and
>   ended, or it comes after the end and asks again whether the agent may have a tree.
> - A tree is live while its root is not revoked and a token or a refresh token of it works.
>   A refresh token that expired less than a minute ago counts here, since a refresh that
>   took it may be under way.
> - The admin role has no grant on the ledger, and may not change an agent, as the role that
>   issues the codes may not. So the lock, the end, the count and the page of ended tokens
>   are database functions (migration 0162).
> - `agent_tree_ends` has `user:<id>` or `admin:<id>`, with the reason `owner_revocation`,
>   `admin_revocation` or `agent_deactivated`. Each call that ended something is one event,
>   `user.agent_authority_ended`, with the counts.
> - An admin's call has used its approval once it commits, so it answers `200` whether or not
>   the denylist took the tokens, and the repair job writes what it did not. The owner gets
>   the `503` of ADR-015 Decision 1.
> - Each tree that ends is told of as #1736 has it, as `agent.tree_revoked`: by the owner's
>   request itself, and after an admin's by the job, since the admin role may not write that
>   someone was told.
> - The approval binds the agent and its owner, and not what else about the agent changes
>   while it waits. An admin sees how many live trees an agent has, and nothing of them.
>
> **Amended 2027-01-02 (#1715):** an account is deleted with the agents it owns (§13), whatever
> the switch says. What the record left open:
>
> - "The owner deactivates or transfers it first" is the person's own deletion. While an agent is
>   active it is `409` with the code `active_agents`, since the account API answers no prose and
>   `conflict` means that only an admin deletes the account. Once all are inactive they go with
>   the account.
> - An admin's deletion, `users.delete` or `admins.delete`, takes active agents too. What its
>   approval binds has their number, so the approver sees how many go, and one created since is
>   another state. `endAgentAuthority` ends what each active one may do, for the reason
>   `account_deleted`; a tree that roots in no agent ends by the trigger of #1725.
> - The key of an agent to its owner stays RESTRICT. The two database functions that delete an
>   account delete its agents before it (migration 0163), and no role may delete one otherwise.
> - Each removed agent is one event, `user.agent_deleted`, with its id and its handle. The ledger,
>   the reports and the events keep the ids.
> - The handle goes to `agent_handles_retired` in the statement that deletes the agent, with the
>   time and nothing of the person. Whoever asks for it is answered as for one in use.
> - The locks go from the account's row to those of its agents, and on as #1704 has them. An agent
>   made active while the deletion waits is seen, since the rule is read after the locks.

## Context

A session's main agent — an agent harness such as Claude Code on a
developer's machine, a process built on an agent SDK, a worker started by a
spawner (any runtime helper that starts nodes and sandboxes them) —
authenticates to QAuth and receives a token. That token is the **first gate**
on what the agent may do, at an MCP server and equally at the CLI tools the
agent can run (for example `gh`, `psql`) — on a host where the model's uid
holds no other credential (§9). The agent then
spawns helpers: teammates, sub-agents, one process per task. Today QAuth can
express one thing about that spawn — the RFC 8693 `act` chain of `client_id`
values — and nothing else. The deployment needs five more things:

1. **Recursive, inspectable delegation.** Every agent has its own scope, and
   the record shows from which agent it inherited what. Today `act` carries
   only `sub` (`ActClaim`, `libs/server/jwt/src/types/jwt-service.ts:15`): no
   instance, no parent token, no timestamp.
2. **A hard, cryptographic gate before any judgement.** A write-capable agent
   spawns a read-only agent, and the child cannot write — enforced by the
   token the child holds, not by a hook, a classifier or a model's restraint.
3. **Live observation.** Which agent, in which session, with which scopes, for
   what purpose, did what — as a tree on the dashboard, while it runs.
4. **A durable agent identity with an owner.** Every name this record had for
   an agent is either shared or ephemeral: a `client_id` names a harness
   _type_ (for example `claude-code`) that every user and every box runs, a `cnf.jkt`
   names a process that dies with it, a `tree_id` names one grant. Nothing names
   "the agent that belongs to this person", so nothing can be attributed to
   it across sessions, bound to a platform identity, or shown to the public
   with its owner's name on it (§13).
5. **Approval from a distance.** The owner sometimes drives a session from a
   remote or mobile owner client, such as a phone, with no shell and no SSH.
   When an agent hits its ceiling, the owner needs to approve one step from
   there — once, or for a while — without widening what the tree was
   granted (§14).

The CLI leg is designed with OS-level authority managers in mind: local
components below QAuth that verify QAuth tokens and enforce grants, with a
token as a ceiling on what may be petitioned (§10). Their rules are the
posture adopted here: a scope is a ceiling on what may be asked for, never a
grant; the verifier canonicalises identity, the agent does not assert it;
expiry refreshes and revocation kills; the authorization server is never on
the actuation hot path. For example, Vitrin OS is one such manager (§10
carries it as the worked example); it is not the only one. The standards cover the grammar of a hop (RFC 8693),
sender constraint (RFC 9449), typed rights (RFC 9396), introspection and
revocation (RFC 7662, RFC 7009), events (RFC 8417, SSF/CAEP), decisions
(AuthZEN 1.0) and, since June 2026, the shape of an agent identity record
(SCIM Agent resource, an individual draft) — and nothing about sessions,
instances, spawn, or a tree. Three 2026 drafts partition the rest (the actor
profile: actor identity and chain shape; Liu: signed per-hop records; Niyikiza:
offline attenuation). In September 2026 none was adopted by a working group; the
OAuth working group adopted the first on 18 December 2026
([Watch list](#watch-list)). QAuth defines the seams itself and says so
([Standards position](#standards-position)).

### What exists today and what this record adds

| Concern           | Today (re-verified 2026-12-31)                                                                                                                                                                                                                                                                                                                                                                            | This record adds                                                                                                                                                                                                                            |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Delegation hop    | `handleTokenExchange`, `apps/auth-server/src/app/routes/oauth/token.ts` — confidential-only, gates 1–4c, `act = { sub: client_id, act? }`, depth ≤ `MAX_DELEGATION_DEPTH` (`apps/auth-server/src/app/helpers/agent-audit.ts`), lifetime capped by the subject's remaining life, no refresh token issued. A DPoP-bound subject token is exchanged only with a proof under its own key                      | A spawn assertion signed by the parent's key, a DPoP proof from the child, an instance thumbprint, and a ledger row per hop                                                                                                                 |
| Session root      | None. `jti` is `randomUUID()` (`libs/server/jwt/src/lib/jwt-service.ts`) without an issued-token row or a parent link. An exchanged token is recorded in Redis with the grant it came from (`recordDelegatedAccessToken`, `apps/auth-server/src/app/helpers/grant-access-tokens.ts`), so a replayed code or refresh token revokes it. No token carries `tree_id`; `sessions` is the browser login session | `tree_id` on every agent access token, inherited unchanged by every exchange                                                                                                                                                                |
| Instance identity | A client may bind its tokens to a DPoP key (`cnf.jkt`, `DPOP_ENABLED`, `dpop_bound_access_tokens`). No agent client has to, and nothing names the instance                                                                                                                                                                                                                                                | DPoP-bound agent tokens (`cnf.jkt`), key held by a local helper                                                                                                                                                                             |
| Chain record      | `events.actor_delegation_chain`, a flattened `client_id` list (`libs/infra/db/src/lib/schema/events.ts`), written by `emitUserEvent` (`apps/auth-server/src/app/helpers/user-events.ts`). `audit_logs` is read-only (#458), and its `findByRealmAndActorClientId` (`libs/infra/db/src/lib/repositories/audit-logs.repository.ts`) has no HTTP caller                                                      | An agent-token ledger keyed by `jti` with `parent_jti` and a stable node id, served by introspection and the dashboard                                                                                                                      |
| Introspection     | `POST /oauth/introspect` (`apps/auth-server/src/app/routes/oauth/introspect.ts`) returns `cnf`, and no `act`, `jti` or `token_use`. Takes a secret or `private_key_jwt`                                                                                                                                                                                                                                   | `act`, `jti`, `tree_id`, `token_use`, `authorization_details`, `qauth_delegation`                                                                                                                                                           |
| Revocation        | Per-`jti` Redis denylist with TTL (`revokeJti`, `apps/auth-server/src/app/helpers/token-revocation.ts`); ownership = `client_id` of the token (`tryRevokeAccessToken`, `apps/auth-server/src/app/routes/oauth/revoke.ts`); `family_id` cascade for refresh tokens only; token exchange refuses a revoked subject or actor token (GATE 3a in `handleTokenExchange`, GHSA-6fcx-34r3-24v4)                   | Revocation by `tree_id` (tree) and `jti` (subtree) with cascade; the user and any live ancestor node in the tree (by its key) may revoke; CAEP `session-revoked` emitted                                                                    |
| Purpose / rights  | RFC 9396 absent; the only reference rejects inbound `authorization_details` on the ID-JAG path (`validateIdJagAssertion`, `apps/auth-server/src/app/helpers/id-jag.ts`)                                                                                                                                                                                                                                   | One RAR type, narrow-only across hops, returned in introspection                                                                                                                                                                            |
| Consent           | The ceremony app draws consent from the Interaction API (`consentStep`, `apps/auth-server/src/app/helpers/authorization-interaction.ts`). It names an agent as one, and an agent always sees it (`canSkipConsent`, `apps/auth-server/src/app/helpers/consent.ts`). It shows no tree ceiling                                                                                                               | The tree ceiling on the consent screen                                                                                                                                                                                                      |
| Resource side     | `@qauth-labs/resource-guard` (`ResourceGuard`, `libs/sdk/resource-guard/src/lib/core.ts`) checks audience, scope, the `act` chain and DPoP, and receives security events. It knows no `tree_id` and sends nothing back                                                                                                                                                                                    | `tree_id`/`jti` normalised, optional event emission and, in 1.x, online decisions (§8)                                                                                                                                                      |
| Events            | A Shared Signals transmitter with push and poll delivery (`libs/server/ssf`, `libs/fastify/plugins/ssf`), webhooks and an event store. No endpoint of QAuth receives events                                                                                                                                                                                                                               | The `tree_id` and `jwt_id` revocation subjects, an RFC 8935 push endpoint for the action events of resources and brokers, and, in v0.6, agent-side transmitters an owner registers                                                          |
| CLI               | None for agents. `apps/cli` is the operators' command line                                                                                                                                                                                                                                                                                                                                                | `qauth-broker` (keys, spawn, `git` credentials and, through adapters, platform and database credentials), a QAuth-side STS whose first credential adapter is `github`, and a PostgreSQL 18 validator module as the example database adapter |
| Agent identity    | None. `oauth_clients.is_agent` is a self-asserted flag on a client registration (`libs/infra/db/src/lib/schema/core.ts`); `developer_id` is the only ownership signal and is NULL for every anonymous DCR client ([ADR-012](./012-dynamic-client-ownership.md)); `logo_uri` and `client_uri` land in the `metadata` jsonb at registration (`apps/auth-server/src/app/routes/oauth/register.ts`)           | An `agents` table — a principal with an owner, a name, an avatar and per-platform bindings — served as a public profile and, in 1.x, as a SCIM `Agent` resource (§13)                                                                       |
| Human approval    | Passkeys, TOTP and a passkey approval for admin operations ship (`apps/auth-server/src/app/admin/approvals`). There is no CIBA, and an agent cannot ask. The step-up of an authorization is a fresh login (`evaluateStepUp`, `apps/auth-server/src/app/helpers/step-up.ts`)                                                                                                                               | A CIBA poll-mode approval request, a passkey-confirmed approval page and a separate elevation leaf for the approved step (§14)                                                                                                              |

Two facts in that table shape everything below. GATE 3c requires the subject
token's `aud` to contain the exchanging client's `client_id`
(`apps/auth-server/src/app/routes/oauth/token.ts:1458`), and `resolveAudience`
sets `aud` to the RFC 8707 `resource` when one is present, else the client's
audience allowlist, else the client's own id
(`apps/auth-server/src/app/helpers/client-auth.ts:521`) — so a child with a
distinct `client_id` can exchange only if the root token already named it, and
an MCP client that sends `resource`, as MCP 2026-07-28 requires, gets a root
token that names nobody. And exchange is confidential-only at three layers
(`allowPublic: false` at `apps/auth-server/src/app/routes/oauth/token.ts:204-205`,
DCR refusal at `apps/auth-server/src/app/helpers/dynamic-client-registration.ts:224`,
CIMD drop at `apps/auth-server/src/app/helpers/cimd.ts:368`) — so a child needs
a credential something other than the model holds.

### Threat model

**T1 — Chain splicing.** A compromised intermediary presents a `subject_token`
and an actor identity from different contexts and the STS mints a chain that
never happened (OAuth WG thread, Feb–Mar 2026). Closed at every hop: the spawn
assertion verifies under the subject token's own `cnf.jkt`, hashes the exact
subject token, and names the child's key, which must equal the DPoP proof's.
There is no `actor_token` to splice; GATE 3c stays as the second binding.

**T2 — Key exfiltration via environment.** A model that can run `env` or a
platform CLI's token command (for example `gh auth token`) reads any secret
placed where the process can. Closed by
custody for per-process keys and node tokens: they live in `qauth-broker`'s
memory behind a unix socket, never on disk or in env. Three credentials
outlive a process on the CLI leg. The upstream app identity's private key
(for the `github` adapter, the GitHub App's) lives QAuth-side — in QAuth's
configuration, or for an agent's own identity in QAuth's store, uploaded by
its one owner (§13) — beside the vend policy and never on the developer box,
so an agent with a shell cannot edit its own ceiling (§9). The other two are
on the box: the agent type's `private_key_jwt` key (never a client secret,
§4(e)), which the broker must load from storage — the user keyring or a 0600
file readable by the broker's uid only — because its public half is operator-provisioned in
the type's `jwks` (§3, §9); and the root refresh token, which the broker keeps
in memory only — a broker restart means a new `login` — and which RFC 9449 §5
leaves bound to client authentication, not to the DPoP key (§3). A same-uid
process that reads both can authenticate as the type and refresh the root
from any host, minting DPoP-bound tokens under its own key with the same
`tree_id`, until the user revokes the `tree_id` (§6). The type key alone buys client
assertions and nothing they mint on their own: an agent type is registered
without the `client_credentials` and JWT-bearer grants (§1), so the key
mints no token by itself; it cannot spawn (GATE 3d needs the parent's DPoP
key, held only in broker memory), cannot root a tree (a root needs a browser
consent the user sees, §1), cannot sign an action event (the broker signs
one with the reporting node's own key, §7), and no endpoint this record adds
accepts a token the ledger does not know (§2). To keep such a leak to one
box, the operator registers one key per box in the type's `jwks` with a
distinct `kid`, never one key per type. **Not closed for what the broker
vends.** A vended platform credential is a plain bearer that
`git credential fill` prints to stdout and that a platform-CLI shim places in
the real CLI's environment (example, GitHub: an installation token in the
real `gh`'s `GH_TOKEN` — so `gh auth token` prints it and any pager or editor
`gh` launches inherits it), and a database leaf sits in the client library
inside the model's own process (example: the `psql` leaf in libpq). The model
can read each and replay it from any host, within its
ceiling — the node's `locations` and `actions` (§5, §9) — for the
credential's upstream lifetime (example, GitHub's hour)
minus the broker's deletion (§6), or the leaf's lifetime (T3), off the
broker's log; a platform may attribute those uses to the platform identity
with no token identifier (example: GitHub attributes them to the App).
Custody covers only what the broker holds: a stored platform-CLI login (for
example `gh auth login`), a
stored git credential, an SSH key or a `.pgpass` already present on the
agent's uid is the user's, not the tree's, and no ceiling here reaches it —
which is why §9 requires that uid to carry no ambient credential. Residual:
the process can still _use_ its key through the broker; and same-uid
isolation is soft — under Yama `ptrace_scope=1` a sibling cannot attach to
the broker or read its memory (where Yama is off, a debugger has its keys and
its refresh token), but it can read any same-uid process's
`/proc/<pid>/environ` (`PTRACE_MODE_READ`, which scope 1 does not restrict),
write to the user's tmux socket, and edit the shim, the git config and the
hooks the parent process will execute, so a same-uid child can make its
parent act; a hard gate between two agents needs two uids or a user namespace
(§12). Whatever the uid, the broker and not the caller decides where a new
node sits (§12): a process that reaches the broker spends the ceiling of the
bound node it resolves to, never a wider one, and can neither graft a node
under another parent nor start a root while it stays under a node. Sender
constraint stops off-host replay of QAuth node tokens, not of the root
refresh path, not of vended bearers, and not misuse within the ceiling.

**T3 — Replay.** DPoP proofs carry `jti`, `iat`, `htu`, `htm`, `ath` and are
accepted for a bounded window (RFC 9449 §11.1); spawn assertions are
single-use with a 60 s life; leaves are single-audience and short; a vended
platform credential is cached per node for at most its upstream lifetime
(example: a GitHub installation token's hour). Residual:
a leaf replayed inside its lifetime at a resource that does not verify the
proof — PostgreSQL (the example database) or an OS-level authority manager,
which RFC 9449 §7.2 concedes for any DPoP-unaware resource, or a resource
listed in `AGENT_BEARER_LEAF_RESOURCES`, whose leaf is bound to no key (§3);
the answer is the lifetime (§6).
_Amended 2026-12-31 (#1662):_ an mcp-guard host with DPoP off is no longer in that
list, because it refuses a bound token (§3).
An OS-level authority manager is in that list for its wire alone,
bearer-shaped and DPoP-unaware,
not as a CLI resource a scope opens: it is the actuation gate one layer
below QAuth, where verb-level scopes that the resource registers (for example
`<resource>:observe` and `<resource>:actuate`) only cap what an
agent may petition, the grant comes from the manager's own consent prompt and
powerbox, and a delivered file descriptor is kernel authority no QAuth
revocation reaches (§10).

**T4 — Confused deputy.** Every agent holds its own token, resource-guard never
forwards a bearer upstream
(`ResourceGuard`, `libs/sdk/resource-guard/src/lib/core.ts`), and every credential
the broker vends is derived by QAuth from the caller's token — resources,
permissions and roles (for the `github` adapter, repositories and
permissions) intersected with its `authorization_details` on the
server — so neither the broker nor the model can be talked into a credential
wider than the token that asked.

**T5 — AS outage.** Existing tokens verify offline until `exp`; nothing
already vended is torn down; the tree stops growing and the broker vends
nothing new, while a cached platform credential carries an in-flight push.
Revocation is fail-open for at most one access-token lifetime and an outage
extends that window — an OS-level authority manager's own written window
says no document may imply otherwise (§10, Example: vitrin).
The dead-man switch (§6) is the broker's pidfd on the process, not a call to
QAuth.

**T6 — Prompt injection.** A hook can be argued out of; a credential cannot.
A read-only child persuaded to write gets `403 insufficient_scope` from
resource-guard's exact match (`missingScopes`,
`libs/sdk/resource-guard/src/lib/scope.ts`), no write permission
from the STS (for `github`, no `contents: write`) — its type's registered
rights exclude it whatever its parent grants (§5) — no writable role from the
validator, and cannot forge its
lineage because `caused_by` is written by QAuth (§5). Not closed: actions
_within_ the ceiling, and the free-text `purpose` a model writes about itself,
which is display, never policy. QAuth authenticates a workload, not an
intelligence; an OS-level authority manager's planning documents say the same
(§10, Example: vitrin).

**T7 — Forged attribution.** Anything an agent writes about itself outside
QAuth is unauthenticated where it lands: a `Co-authored-by` or `Author` line
in a commit, a `QAuth-Session` trailer, a model name, a `purpose`. Anyone can
write any of them into any commit in any repository, and the agent itself can
(T2: a same-uid process edits the hooks that write them). Closed for what
QAuth records and only there: an agent identity is a row QAuth owns (§13), a
node is a key QAuth verified (§3), an action event is a SET whose transmitter
QAuth registered and whose subject `jti` the ledger knows — from the broker,
signed by that node's own key (§7) — and a public
profile states what it does and does not attest. Not closed: the world
outside the ledger. A commit that names an agent is a claim until the owner's
own systems tie its hash to a node (§9, provenance; those systems are out of
scope here), and a model name is a
harness's report of itself, never something QAuth verified (§7). No surface
in this record presents either as QAuth's word.

**T8 — Approval fatigue.** An agent under prompt injection asks for more
rights again and again, until a tired owner taps yes — the push-bombing
pattern known from MFA. Closed as far as a gate can close it (§14). Asking
needs a scope of its own, which no approval can grant or extend. A
per-`tree_id` budget caps how often a node may ask. A mute turns further asks into silent
denials. The approval page shows the typed request from QAuth's own records;
the model's words appear only in an attributed box. And an approval covers
one delta, for one node, for a bounded time, and is never passed down. Not
closed: an owner who approves what they should not. The record can make each
approval small, specific and costly to ask for; it cannot make the owner
read it.

The invariant the record exists to make provable: for every child token `c`
with parent `p`, `scope(c) ⊆ scope(p)`, `scope(c) ⊆ registered(type(c))`,
`aud(c) ⊆ aud(p)`, `mode(c) ≤ cap(type(c))`, `exp(c) ≤ exp(p)`,
`rights(c) ⊆ rights(p)`, `rights(c) ⊆ registered_rights(type(c))`,
`depth(c) ≤ 4`, `actors(c) ≤ 4`, `tree_id(c) = tree_id(p)`, `cnf(c)` = the key
that presented the
exchange, and the exchange was authorised by the holder of `cnf(p)` — the
node the broker resolved the caller to, never one a request named (§12).
_Amended 2026-12-31 (#1662):_ `depth` is the ledger's count of spawns from the root,
and `actors` is the number of actors in `act` (§4, "Two counts").
Each is one check at mint; by induction every leaf is bounded by the root,
and the root by the human's consent, which shows its scopes and its rights
(§11), within its type's registration and, when it names an agent, that
agent's root ceiling (§13). One consequence of
[ADR-007](./007-mcp-first-positioning.md)'s maintainer decision: the modes are
independent scopes and the check is exact set inclusion, so **a parent holding
only `agent:exec` cannot hand out `agent:readonly`**. The root grant carries
the union of the modes the tree may use, each child takes a subset, and the
consent screen shows the union (§11). An elevation (§14) stands outside this
chain on purpose: no exchange derives it, a passkey-confirmed approval of one
delta bounds it instead of a parent, and it can neither spawn nor narrow — so
no child ever holds what it grants. Its type's registered scopes and rights
still bound it (§14, step 1).

## Decision

One switch gates all of it: `AUTHORITY_TREE_ENABLED`, a boolean in the auth env
schema, default **`false`** — the shape `ID_JAG_ENABLED`,
`WALLET_FEDERATION_ENABLED` and `HYBRID_SIGNING_ENABLED` set. When false,
nothing in this record runs: no `tree_id` is minted, no ledger row is written,
no new gate is evaluated, and the token exchange is byte-for-byte today's,
whatever the seed manifest or any `AGENT_*` setting says. When true,
P0's behaviour applies to every agent-client mint, and the new exchange
gates, as each phase lands them, run as §4 states. Remote approval (§14) has
a second switch, `REMOTE_APPROVAL_ENABLED`, default `false`, which does
nothing unless `AUTHORITY_TREE_ENABLED` is on.

_Amended 2026-12-31 (#1679):_ turning `AUTHORITY_TREE_ENABLED` off starts no
tree and ends each live one at its next refresh.

### 1. Session root — `tree_id` on agent access tokens

Every access token minted to an agent client (`isAgentClient`,
`apps/auth-server/src/app/helpers/client-resolution.ts:94`) from a
human-consented grant carries `tree_id`: an opaque string, unique within the
issuer, of at least 128 bits from a CSPRNG (`randomUUID()`, as `jti` is),
minted once per `authorization_code` grant and bound to that grant's consent
record. The client is an agent here when it was one at the approval: one that
drops `is_agent` before it redeems the code (a CIMD document can, for that
moment alone) gets a `tree_id` all the same. It is a column on the
`refresh_tokens` row, copied on rotation as `family_id` already is
(`libs/infra/db/src/lib/schema/tokens.ts:178`), so a
refreshed token keeps it; every token derived by exchange inherits it
unchanged. The agent the grant names (§13), when it names one, travels the
same way: a nullable `refresh_tokens.agent_id` beside `tree_id`, copied on
rotation, inherited by every exchange. The ID token issued by the same code
exchange does **not** carry
it. The ID token's own `sid` (Front-Channel Logout 1.0 §3) is a different
identifier: it names a User-Agent or device session for logout, which
QAuth's `sessions` row is and this grant identifier is not, and one browser
session may root several grants. A `client_credentials` token carries none
and cannot root a tree: exchange already requires an enabled user
(`apps/auth-server/src/app/routes/oauth/token.ts:1474`), so the root of a tree
is always a human `sub`. An agent type (an agent client whose
`max_agent_mode` the seed manifest set) holds only the grants a tree uses:
`authorization_code` and `refresh_token` for a root type, the token-exchange
grant and, from P5, the CIBA grant (§14). With the switch on, the seed
manifest refuses every other grant for an agent type, `client_credentials`,
the JWT-bearer grant and the device grant among them, as it refuses a client
secret (§4(e)), and the token endpoint refuses them to an agent type whatever
its stored row says. So an agent
type's key mints no token on its own (T2). An agent client that is not an
agent type keeps the grants it has today, and its `client_credentials` token
reaches nothing this record adds (§2).

**One root per main-agent process.** The broker runs the `authorization_code`
grant when a main agent's harness adapter registers its harness
`session_id` and pid over the socket (the registration
[Harness adapter contract](#harness-adapter-contract) describes for
teammates; for example, Claude Code's adapter does it from its `SessionStart`
hook), so one harness session is one `tree_id`, the ledger's root row records the
harness `session_id`, and the root key is the one keyed to that process. The
broker starts a root only for a registration whose caller resolves to no
bound node (§12). From under a bound node a session registration is a child
of that node, never a new root, so no process can log in its way out of a
node's ceiling while it stays under that node (§12). The broker's
authorization request carries
`qauth_binding_code`, a short code the broker also returns to the
registering adapter, which shows it in the session; the consent screen shows
the same code (§11), so the person can match the screen to the session they
started. The code is a matching aid and proves nothing, since a model can
print any code into its own session. It is display only and never
evaluated, and QAuth accepts it only on an agent type's authorization
request (any other client's is `invalid_request`): at most 8 bytes
matching `^[A-Z0-9]+$`, and anything else is `invalid_request`. A resumed
session (same `session_id`; for example, Claude Code's `--resume` and
`--continue`) reuses its root only when the dead-man walk (§6) did not
reach QAuth at the process's exit. Even then, the root lives only while the
grant's refresh token lives (ADR-015 question 8, decided 2026-10-06), and
the broker binds the resumed process to that root only after the person
approves the root's consent screen again (§11). The broker's authorization
request for it names the live root's `tree_id`; QAuth shows the screen only to
the root's own user for the root's own type, with the root's ceiling
unchanged and the resumed session's binding code, and the code exchange
continues that `tree_id` and refresh family without extending the family's
expiry. Until then the resumed process is under no node. A
second harness process is a second root with its own `tree_id`. The cadence is a
per-host setting, default one root per process. A host may choose one root
per broker start instead, as a daemon host does (decision 8, decided
2026-10-09). On such a host the shared root's node is the broker's own
process (ADR-015 question 8), so a process the broker starts is under it
(the broker is never a child subreaper, and it opens the login browser
outside its own process tree, so neither an orphan nor the browser is under
it), and a session registration whose caller resolves to that node joins it; one
from under a node below it is a child registration there (§12). A
registration from any other process under no node starts a root of its own,
through its own consent screen.

The return leg is a native app's (RFC 8252 §7.3): the broker opens the user's
browser on the authorization URL with PKCE `S256` and a `state` it minted,
binds an ephemeral port and listens once on a loopback redirect URI —
`http://127.0.0.1:<port>/callback`, the IP literal rather than `localhost`,
which §8.3 says is NOT RECOMMENDED — receives the code there, checks
`state`, closes the listener (§8.3: open the port for the request, close it
on the response) and exchanges the code as the type's confidential
`private_key_jwt` client. QAuth accepts any port on a registered `http`
loopback redirect URI, as §7.3 requires (`redirectUriMatchesRegistered`,
`apps/auth-server/src/app/helpers/oauth-redirect.ts:114`, called at
`apps/auth-server/src/app/routes/oauth/authorize.ts:181`; PR #415). So no
port is fixed, and the type's seeded `redirect_uris` holds one portless
entry (decision 7). Plain-HTTP loopback passes the environment gate in
every profile —
`development` allows it outright, `staging` and `production` because they
require PKCE (`isRedirectUriAllowedForPolicy`,
`apps/auth-server/src/app/helpers/oauth-redirect.ts:152`).

A subject token with no `tree_id` — a legacy token, or one issued to a non-agent
client whose `aud` happens to name the agent — is not left without one: the
exchanged token **starts a new tree** with a fresh `tree_id`, depth 0, and a
`kind: root` ledger row (§2) whose `origin_jti` and `origin_client_id` record
the subject's `jti` and `client_id`. Refusing would break an exchange that
works today; an agent token with no `tree_id` is one no tree can revoke.

A `refresh_tokens` row with a NULL `tree_id` gains none by refresh. Such a row
predates the migration, or the person approved it while its client did
not declare `is_agent`. No refresh mints a `tree_id`: one comes only from a code
grant whose consent screen showed the persistence rung (§11), or from the
exchange rule above, whose new tree has no refresh family. A client that
starts declaring
`is_agent` after consent (for example, a CIMD document that changes) was
never shown it. So the family keeps today's lifecycle, and it is the one
agent-client grant whose tokens carry no `tree_id`: sign-out ends it (decision
1; ADR-015 question 11), revoke-all reaches it (ADR-015 §1), and its tokens
reach a tree only by the exchange rule above, which bounds that tree by the
subject token's remaining life. A longer tree takes a new authorization,
through its consent screen.

One case is refused (decided 2026-10-09, ADR-015 question 12). A subject
token with no `tree_id` whose `iat` is earlier than the user's last
revoke-all (§6) is refused. Such a token has no ledger row, so revoke-all
cannot reach it. That time is a per-user timestamp in Postgres, cached in
Redis (_Amended 2027-01-02, #1727:_ not cached). The refusal is
`invalid_request`, as for any refused subject token (RFC 8693 §2.2.2).

`tree_id` is a QAuth-defined claim. It is deliberately not `sid`, the
IANA-registered "Session ID" claim (OIDC Front-Channel Logout 1.0 §3;
Back-Channel Logout 1.0 §2.4 carries it in the Logout Token), which names
the browser session on QAuth's ID and logout tokens (ADR-019 Decision 3).
One name cannot carry both (decided 2026-10-11, maintainer). No
specification defines a tree identifier in an access token; this record
defines it, and the Standards table records its position: **a tree roots in
the human's authorization grant to the root agent, not in a browser
session**. Introspection returns it as a service-specific member (RFC 7662
§2.2).

### 2. Ledger, not wire — the agent-token ledger

Every mint of a `tree_id`-carrying token for an agent client — the
`authorization_code`, `refresh_token` and exchange grants; a
`client_credentials` token (§1) writes nothing — writes one row to a new
table, `agent_token_ledger`: `jti` (key),
`tree_id`, `realm_id`, `user_id`, `agent_id` (nullable; the principal the tree
roots in, §13, copied from the root row to every descendant), `node_id`,
`parent_node_id` and `parent_jti`
(null at the root), `kind` (`root` | `refresh` | `spawn` | `narrow` |
`id-jag` | `elevation`, §14), `origin_jti` and `origin_client_id` (set only on the `kind: root`
row a subject with no `tree_id` started, §1), `client_id`, `instance_jkt`,
`scope`, `aud`, `authorization_details`, `depth`, `spawn_receipt` (the
verified spawn assertion's claims, §4), `approval_receipt` (the owner's
approval of an elevation, §14), `issued_at`, `expires_at`,
`revoked_at`, `revoked_by`, `revoke_reason`. Only public identifiers are stored
— never a token, key or secret, the rule `audit_logs` already keeps. Rows
outlive their tokens and are purged by `AGENT_LEDGER_RETENTION_DAYS` (default
90). **A ledger write failure fails the mint**: a token the ledger does not
know is a token the tree cannot revoke. **And a token the ledger does not
know is refused everywhere this record adds**: the STS on every adapter's
route (§9), the CIBA backchannel endpoint (§14), the node leg of the
identifier API (§6), the push endpoint's subject check (§7), and
introspection's answer to a node about its ancestors (below). A
`client_credentials` token, a token of a family with no `tree_id` (§1) and any
other token without a row reach none of them; at the token endpoint a
subject with no `tree_id` keeps §1's rules.

A **node** is a process, not a token — or, for the by-type case in
[Harness adapter contract](#harness-adapter-contract), a key the session
process holds on a sub-agent type's behalf. `node_id` is minted at the first row for a (`tree_id`,
`instance_jkt`) pair; every later token under that key in that
session — a renewal, a narrowing — joins it, so a 300 s renewal is a new row
under the same node, and the dashboard tree and subtree revocation key on
nodes. Until §3 lands a node is one token.

Introspection serves the row: `POST /oauth/introspect` adds `act`, `jti`,
`cnf` and `authorization_details` (registered members), the QAuth markers
`tree_id` and `token_use`, and one service-specific member, **`qauth_delegation`**
— `node_id`, `parent_jti`, `depth`, `revoked`, `agent` (the row's
`agent_id` handle, absent when NULL, §13) and `chain`, a root-first array
of `{ jti, client_id, issued_at }` for a resource caller; ancestors' `jkt` and
`scope` are returned only to the session owner's portal and to a node of the
same tree presenting its own DPoP-bound token (§6), which already hold them
(RFC 7662 §2.2 lets the AS answer each caller differently). The name is
vendor-prefixed on purpose: `delegation` is already a registered JWT claim
(OpenID Federation 1.0 §13.6) with unrelated semantics. RFC 8693 §4.1 forbids
using prior actors in access-control decisions; the chain is for audit and
display. Introspection and revocation accept `private_key_jwt` (#626).
_Amended 2026-10-09 (maintainer):_ that change moves to ADR-017's F0, not
this record's P1a.

**The chain is not `act`.** _Amended 2026-12-31 (#1662):_
`qauth_delegation.chain` is not `act` in another order. The chain starts at the
root and has an entry for each token on the way down, a narrow and a child of
the same type included. `act` starts at the newest actor and has one object for
each change of agent type (§3). The two can differ in length, so no reader may
match them by position. An answer of `active: false` carries neither. QAuth
hides no actor from a caller, so it never sends `chain_complete`, the member
with which the actor profile (§3) reports a hidden actor (its §8.3).

**draft-liu's `delegation_chain` claim is not adopted** (the Alternatives
table has the size, the `wit://` scheme — WIMSE defines `wimse://` and has
asked IANA to register it, WIMSE-ID — and the moving signed-field set); its
own §10.6 names "chain by reference" — a compact token plus introspection —
as the mitigation, and that is this decision. Trigger to
revisit: working-group adoption, or a stable signed-field set. The ledger
holds every field of its record except the two detached signatures, so
emitting the claim later is a serialisation, not a migration.

### 3. Instance identity — DPoP-bound tokens, keys in a helper

Agent tokens are DPoP-bound (RFC 9449) to a per-process key: `cnf.jkt` names
the process, `token_type: DPoP`. Agent types are registered with
`dpop_bound_access_tokens: true` — operator-set, seed manifest only, like
`max_agent_mode` (`libs/infra/db/src/scripts/seed-oauth-clients.ts:102`) — so
a token request without a `DPoP` header is refused (§5.2); §5's "regardless
of grant type" makes the exchange grant carry the proof. The root client is
confidential (`private_key_jwt`), so its refresh token is sender-constrained
by client authentication, not by the key — §5 says exactly that.

_Amended 2026-10-09 (maintainer, ADR-017 question 10):_ QAuth has one DPoP
verifier, behind `DPOP_ENABLED`. This record and ADR-017 share it.

**Node and leaf.** A **node token** — `aud` names an agent type, itself or a
child — can spawn or narrow and is always DPoP-bound. A **leaf token** is
minted by narrowing (§4) with `resource` = one resource and can do neither. A
leaf is DPoP-bound too and carries `cnf.jkt` — except a leaf whose resource is
listed in `AGENT_BEARER_LEAF_RESOURCES` (below), the one election that mints
an unbound leaf — even across a bearer-shaped wire: for example,
PostgreSQL's `oauth` method and an OS-level authority manager's handshake
(§10) never carry a
proof, but both are single-scheme, DPoP-unaware verifiers, which RFC 9449 §7.2 foresees accepting a DPoP-bound
token as a bearer; there `cnf.jkt` is an instance label, not a sender
constraint, and the protection is the short lifetime (§6) and the single
audience — an accepted, stated weakness. The one case
§7.2 forbids is a dual-scheme resource receiving a DPoP-bound token as Bearer:
a resource-guard host with DPoP verification on, reached by an MCP client that
sends Bearer only (for example, Claude Code's does, by the documentation read
2026-09-21).
For exactly those resources, and for a resource-guard host with DPoP off (below),
the operator lists the resource identifier in `AGENT_BEARER_LEAF_RESOURCES` (default empty,
operator-set like `ID_JAG_TRUSTED_ISSUERS`) and QAuth exercises §5's election:
their leaves are `token_type: Bearer` without `cnf`, protected by lifetime and
audience alone. resource-guard's DPoP verification is a per-resource opt-in; a
resource that opts in is reached through the broker's proxy (§9) or listed.

**A guard that cannot check a bound token refuses it.**
_Amended 2026-12-31 (#1662):_ mcp-guard (`@qauth-labs/resource-guard`) refuses
a token that carries `cnf` while its DPoP check is off
(`libs/sdk/resource-guard/src/lib/sender-constraint.ts`). It does not read the
token as a bearer. So the operator of such a host either turns the check on or
lists the resource in `AGENT_BEARER_LEAF_RESOURCES`.

A verifier that has never heard of DPoP, such as a database or an OS-level
authority manager, still gets a bound leaf and reads it as a bearer, because
§10 uses `cnf.jkt` as the name of the instance. This is a deviation from the
actor profile (below). Its §3.7 says that a recipient "MUST NOT treat a token
carrying a top-level `cnf` claim as a bearer token solely because it does not
support the confirmation method". RFC 9449 §7.2 expects a resource that is
unaware of DPoP to do exactly that.

**The model never touches the key.** Keys are generated and held by
`qauth-broker` (§9), one per agent process, in memory, keyed to the process's
pidfd (§12), never on disk, in env or in a file the model can read —
draft-ietf-wimse-aims-01 §8: the LLM MUST
NOT have access to an agent's credentials. The broker signs proofs and
assertions on request and never returns a private key. A key dies with the
process (§6). The one exception is a by-type sub-agent node
([Harness adapter contract](#harness-adapter-contract)): its key is held per
(session, agent type) behind the proxy path and dies with the session process.

`act` follows the shape of draft-ietf-oauth-actor-profile-00, "the actor
profile" or "the profile" from here to the end of §4: `iss`, `sub`,
`sub_profile` set to `ai_agent`, and an optional nested `act` (its §3.4). `iss`
is the realm's issuer identifier, the namespace of `sub`. `sub` is the actor's
`client_id`, the value that an RFC 7523 client assertion presented as
`actor_token` would yield (profile §5.2.1, §5.2 rule 2; its §13.2 calls `iss` =
`sub` = `client_id` the conformant pattern for such an assertion). The
profile's §3.2 keeps `client_id` itself the identity of the OAuth client, so
the actor's identifier is the (`act.iss`, `act.sub`) pair, durable and never a
thumbprint (profile §13.10). The nested `act` is the prior chain (profile
§3.6), preserved exactly.

This deviates from a SHOULD of the profile's §13.5: when several actors share a
client registration, it wants `act.sub` to identify the specific actor. QAuth
keeps the instance in `cnf.jkt` and the ledger node instead, because the
profile's §13.10 says that `act.sub` SHOULD NOT be key-derived and this record
mints no other per-instance identifier (§2; Alternatives, "One DCR client per
agent instance"). Prior actors' thumbprints live in the ledger, not inside
`act`: RFC 8693 §4.1 makes `act` members identity claims only, and the profile
leaves per-actor confirmation members out of its scope. The current presenter
is the top-level `cnf` (profile §3.7). `actClaimSchema`
(`libs/server/jwt/src/lib/access-token-claims.ts:29`) becomes a loose object
requiring `sub` and admitting `iss` and `sub_profile`, so extension members are
ignored rather than stripped (profile §3.4).

**The root has an actor.** _Amended 2026-12-31 (#1662):_ the maintainer decided
this on 2026-12-29. With the switch on, a token that the code grant issues with
a `tree_id` (§1) carries `act = { iss, sub, sub_profile }` of its own client,
and so does each refresh of it. The person's consent names that agent, and the
profile says that a code-grant token with such a basis "carries `act`" (its
§6.5). Without it, the first agent would disappear from the chain at the first
exchange. The refresh writes the same object again. The object follows from the
client and the realm's issuer, so nothing new is stored. Whether a refresh
writes it depends on the family's `tree_id` alone, never on the client's
settings at that moment. The `tree_id` does not change in a family, so a
refresh carries the `act` of its grant, as the profile's §6.5 wants. A refresh
family with no `tree_id` keeps today's lifecycle here too: its code grant
issued no `act`, so its refreshes carry none.

- An agent's root token is then refused wherever a token with `act` is refused
  today (`family-token.ts`, `management-token.ts` and `ssf-receiver.ts` in
  `apps/auth-server/src/app/helpers/`, and `admin/pipeline.ts`), as ADR-015
  Decision 3 wants. The audit row of a root's request names the agent as the
  actor, not the person (`helpers/user-events.ts`).
- An agent client without a mode is not an agent type, but its code grant gives
  a `tree_id` too (§1). So the rule covers it, and its exchanges write the new
  shape as well.

**An `iss` no longer marks an administrator.** _Amended 2026-12-31 (#1662):_
today `isAdminActChain` (`apps/auth-server/src/app/helpers/admin-act-chain.ts`)
takes an actor that names an `iss` or a `client_id` for an administrator who
acts for a user, and ADR-019 Decision 7 rests on that. With the switch on, each
actor that QAuth adds for an agent names an `iss` too. #1700 changes the check
together with the shape, and neither may land without the other.

**Inherited actors are copied byte for byte.** _Amended 2026-12-31 (#1662):_ an
exchange adds, removes and rewrites no member of an actor it inherits, and it
keeps the members it does not know (profile §3.6.2). `sub_profile` is
`ai_agent` on each actor that QAuth adds for an agent. `client_profile` never
appears in `act` (profile §3.4). A `may_act` is never copied into the new token
(profile §5.3).

**An old actor without `iss` is copied as it is.**
_Amended 2026-12-31 (#1662):_ only a token minted before the switch was turned
on has such an actor. QAuth never adds the member to an inherited actor, which
the profile's §3.4 forbids. The new chain then holds an incomplete actor, for
at most one access-token lifetime, since no child outlives its subject token.
This is a deviation: the profile does not let a chain with such an actor into a
conforming token. Refusing it instead would break every exchange that is
running at that moment.

**Worked example.** _Amended 2026-12-31 (#1662):_ `lead` is a root type whose
`spawn_allowlist` names `reviewer` and itself, in the realm whose issuer is
`https://auth.example.com`. The root's `act`:

```json
{
  "iss": "https://auth.example.com",
  "sub": "lead",
  "sub_profile": "ai_agent"
}
```

The `act` of a `reviewer` that this root spawns:

```json
{
  "iss": "https://auth.example.com",
  "sub": "reviewer",
  "sub_profile": "ai_agent",
  "act": {
    "iss": "https://auth.example.com",
    "sub": "lead",
    "sub_profile": "ai_agent"
  }
}
```

| Token                  | How it is minted                     | `client_id` | `act`                        | Actors in `act` | Ledger `depth` |
| ---------------------- | ------------------------------------ | ----------- | ---------------------------- | --------------- | -------------- |
| Root                   | The code grant, and each refresh     | `lead`      | The first object             | 1               | 0              |
| Child of another type  | The root spawns a `reviewer`         | `reviewer`  | The second object            | 2               | 1              |
| Child of the same type | The root spawns a `lead`             | `lead`      | The first object, unchanged  | 1               | 1              |
| Leaf                   | The `reviewer` narrows its own token | `reviewer`  | The second object, unchanged | 2               | 1              |

### 4. Spawn = RFC 8693 exchange with a parent-signed spawn assertion

A spawn is one `POST /oauth/token` with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, made by the
broker on the child's behalf: `subject_token` is the parent's token,
`subject_token_type` the access-token URN, and:

- **(a) `DPoP` header** — the child's proof, signed with the child's fresh key.
- **(b) `spawn_assertion`** — a new token-request parameter (RFC 6749 §8.2 is
  the extension point; draft-liu §5.2 adds `delegatee_id` the same way): a JWT
  typed `typ: spawn-assertion+jwt`, token-type identifier
  `https://schemas.qauth.dev/token-type/spawn-assertion/v1-rc.0`, signed by the
  **parent's** DPoP key with its public key in the `jwk` header: `iss` =
  parent `client_id`, `sub` = child `client_id`, `aud` = QAuth issuer
  identifier (the RFC 10070 rule), `iat`, `exp` ≤ `iat` + 60 s, `jti` (single
  use), `ath` = the hash of the `subject_token` computed as RFC 9449 §4.2
  computes it for a DPoP proof (binding one token instance, the property of
  `par_hash` in draft-niyikiza-oauth-attenuating-agent-tokens-02 §4.6),
  `cnf.jkt` = the child's key
  thumbprint, `scope` = the ceiling the parent grants, `authorization_details`
  = the child's purpose and rights (§5), optional `resource`/`audience`.

_Amended 2026-12-31 (#1662):_ revision `-02` of that draft keeps `par_hash` in
§4.6 and adds `aat_hash` (§7.2). `aat_hash` does for its proof what `ath` does
for a DPoP proof, but it hashes the token's signing input, as `par_hash` does,
and not the whole token. No rule of this record changes: `ath` in the spawn
assertion stays RFC 9449's.

The AS adds one gate, **3d**, after GATE 3c and before the enabled-user check:
when the subject has a ledger row, that row has `revoked_at IS NULL` (the
denylist half already ships: GATE 3a refuses a revoked subject or actor token
on every exchange, `apps/auth-server/src/app/routes/oauth/token.ts:1431-1449`,
GHSA-6fcx-34r3-24v4); `typ` exact; header `jwk` thumbprint equals the subject
token's `cnf.jkt`; signature verifies under that key; `aud` equals the issuer;
unexpired, lifetime ≤ 60 s; `jti` unseen (Redis, the `consumeIdJagJti` idiom,
`apps/auth-server/src/app/helpers/id-jag.ts:244`; a store that does not answer
⇒ nothing is issued, see "Errors" below);
`ath` matches the presented `subject_token`; `sub` equals the authenticated
client; `iss` equals the subject token's `client_id`; `sub` is in the
registered `spawn_allowlist` of the `iss` type (one `oauth_clients` lookup by
the subject token's `client_id`, operator-set like `max_agent_mode`) — so the
root's `aud` bounds which types the tree may contain and each type's own
allowlist bounds what it may spawn, including itself; a same-key narrow
presents no assertion and never reaches this check; `cnf.jkt` equals the DPoP
proof's key; and when (`tree_id`, `cnf.jkt`) already names a node, that node has
`revoked_at IS NULL`, the same `client_id` as the assertion's `sub` and the
same parent node as the subject token's — a spawn onto a revoked or foreign
key is `invalid_request`, so a revoked node cannot be renewed by the next
sweep and two agent types can never share one node. Any failure but a type
outside the allowlist ("Errors" below) is
`invalid_request` (RFC 8693 §2.2.2), as the shipped subject-token gates
(GATE 3, 3a, 3b and 3c) answer, and each is audited (the ledger check also
runs for a legacy bearer subject, where
it is the only new part of 3d; GATE 4d below runs for every subject, bearer
or bound). The DPoP key is generated per process and
is never a key registered in the type's `jwks`, so no assertion it signs can
authenticate the client. The client-assertion verifier takes an assertion with
no `typ`, or with `JWT` or `client-authentication+jwt`, and no other
(`isClientAssertionTyp`, `apps/auth-server/src/app/helpers/client-assertion.ts`),
so it already refuses `spawn-assertion+jwt` and `secevent+jwt`. DPoP-proof
verification rejects any JWT carrying `sub`, `cnf` or `events`, and the push endpoint
requires `events` and rejects `cnf` and `htm` in a SET the key signs (§7), so
the four JWT types the key family produces are disjoint by `typ` and by
claim set, not by `typ` alone. The verified claims
become the row's `spawn_receipt` — the post-hoc proof the OAuth-list thread
distinguishes from cross-validation, and the dashboard's "who authorised this
hop". **A subject token that carries `cnf` cannot be exchanged to a new key
without a spawn assertion**; a DPoP-bound token presented by a party that
cannot prove the holder authorised it is exactly the captured token GATE 3c
exists to stop.

**Where a new actor comes from.** This is **QAuth-defined**.
_Amended 2026-12-31 (#1662):_ the actor profile (§3) knows two sources of a new
actor in a token exchange: a validated `actor_token`, and the authenticated
client that the subject token's `may_act` names (profile §3.6). It lets a
companion profile define another source, if that profile says how the source
sets the actor's `iss` and `sub` and how it proves the new presenter (profile
§11). This record is that companion profile:

- `iss` is the realm's issuer.
- `sub` is the `client_id` that the exchange authenticated.
- The presenter is proved by the DPoP proof under the key that the spawn
  assertion names. A subject token with no `cnf` takes no assertion. There the
  presenter is the client that the exchange authenticated and GATE 3c admitted.

A proof under the subject token's own key is a continuation, and a proof under
any other key is a presenter rebind (profile §5.4, Table 7). A continuation is
open only to the client that the subject token names in `client_id`. In a tree,
the same key from another client is `invalid_request`, since two agent types
never share one node and no spawn assertion allowed the change. A subject token
with no `tree_id` has no node. There such an exchange works as it does today,
adds the client as an actor and starts a new tree (§1). The profile's own shape
for an OAuth client is its §5.2.1 — the child's RFC 7523 client assertion as
`actor_token` with `actor_token_type=urn:ietf:params:oauth:token-type:jwt`,
which GATE 2 refuses today
(`apps/auth-server/src/app/routes/oauth/token.ts:1366`) — the future
conformance path, **not adopted** for the reason the Alternatives table gives.

**An `actor_token` brings no chain.** _Amended 2026-12-31 (#1662):_ with the
switch on, an `actor_token` that has an `act` of its own is refused with
`invalid_request` (profile §5.2 rule 1). One without an `act` is checked as it
is today and never sets the actor, which is always the client that the exchange
authenticated. This is a deviation: the profile's §5.2 rule 2 takes the new
actor from the `sub` of the `actor_token`, and in a QAuth access token that is
the person.

**Errors.** _Amended 2026-12-31 (#1662):_ a refused exchange answers with the
code of its reason:

- `actor_unauthorized`, for a client that the `spawn_allowlist` of its parent's
  type does not name: policy forbids the pair (profile §3.6.2, §9).
- `invalid_request`, for a broken, replayed or mismatched assertion, a revoked
  row, and a depth over either cap ("Two counts" below).
- `invalid_scope`, for a scope over the ceiling.
- `invalid_dpop_proof`, for a bad proof.

When several apply, the answer is the first of these groups: client
authentication and proof, then `invalid_request`, then the rest, GATE 4b's
`invalid_target` included (profile §9). QAuth puts GATE 4d's
`invalid_authorization_details`, which the profile does not name, in that last
group too. A store that does not answer is no refusal. The answer is then `503`
`temporarily_unavailable`, and nothing is issued.

The existing gates all still run and all still narrow: **(c)** GATE 3c and
the 3d allowlist bound the types, as above; **(d)** GATE 4a scope ⊆ subject
scope, and now ⊆ the assertion's `scope`; **GATE 4d**, the bound of the
client's own registration. Its scope half, scope ⊆ the child type's registered
`oauth_clients.scopes` (`validateScopes`,
`apps/auth-server/src/app/helpers/client-auth.ts`), runs on the ID-JAG branch
today and on the delegation branch with this switch (#753), so a type registered
without `write:*` can never hold it whatever its parent grants — GATE 4c gives
the same floor for `agent:*` through `max_agent_mode` (`enforceAgentScopeCap`,
the same file). GATE 4d's rights half gives it for rights: the child's
`authorization_details` ⊆ its type's
`registered_rights` (§5), `invalid_authorization_details` otherwise, so a
type registered without a write action never holds one either; GATE 4b
`aud` ⊆ subject `aud`; the lifetime clamp; the two depth caps; rights narrowing
(§5).
**(e)** The requesting client is the child's agent type, authenticated by a
`private_key_jwt` client assertion under a key the broker holds; exchange
stays confidential-only. An agent type never authenticates by client secret
(decided 2026-10-09, ADR-015 question 2). It is registered with
`private_key_jwt`, and the code already refuses a secret from such a client
(`apps/auth-server/src/app/helpers/client-auth.ts:183`). The client
credential names the type, not the instance (§9); the instance is the DPoP key (§3). The minted token: `sub` = user,
`client_id` = child type, `cnf.jkt` = child key, `act` extended unless its
newest actor is the child's type already (below), `tree_id`
inherited, new `jti`, **no refresh token** — the code's invariant stands, so
`exp(c) ≤ exp(p)` holds on the token itself. A node renews by re-spawn under
its parent's current token with a fresh assertion for the same key, root-down
in one broker sweep (the root by its refresh token); the new row joins the
same node.

**Narrow versus spawn.** A **self-narrowing** — same client _and same key_,
deriving a single-audience leaf — is `kind: narrow`: the DPoP proof under the
subject token's own key is the possession proof (presenter continuation,
profile §5.4, Table 7), no assertion is needed, `act` is preserved exactly
(profile §3.6.2, Table 4, so a leaf spends no depth), and a ledger row is
written all the same. **Same-type children.** A harness spawning a teammate of its own type
(for example, Claude Code does) is a child whose
`client_id` equals its parent's: a full hop, `iss` = `sub` in the assertion,
allowed only when the type's own `spawn_allowlist` names itself (GATE 3d) —
its `client_id` is always in `aud` for the narrow, so 3c alone would not gate
it — a new key, `act` unchanged, ledger depth counted.
_Amended 2026-12-31 (#1662):_ the child is the same actor as its parent, `iss` and
`sub`, so the chain is left as it is (profile §3.6.2, Table 4). Its new key and
its own ledger row tell it apart. A spawn's
`audience`/`resource` names the child's own `client_id`, the types it may
itself spawn and the resources it may reach, all ⊆ the parent's `aud` (GATE
4b) and, for the types, ⊆ the child type's allowlist (3d).

**When an exchange adds an actor.** _Amended 2026-12-31 (#1662):_ an exchange
leaves `act` as it is when the newest actor of the subject token is the
requesting client already. That is a narrow, or a child of the same type. In
every other case it adds the client as the newest actor, also when the subject
token has no `act`, so no exchange mints an access token without one. Two
actors are the same when their `sub` is equal, and their `iss` too where the
inherited actor has one.

**Two counts.** _Amended 2026-12-31 (#1662):_ `MAX_DELEGATION_DEPTH` counts the
actors in `act`, as it does today. The ledger's `depth` counts the spawns from
the root, which is 0. Both are at most 4, and a spawn over either count is
`invalid_request`. The root's own agent is the first actor (§3), so a
lead, a teammate, a process and a tool of four different types still fit. An
exchange inside a tree that is not a narrow counts as a spawn. A narrow needs
the subject token's own key, so an exchange of a tree's token that is bound to
no key always counts as one. An exchange of a token with no `tree_id` is
neither: it starts a new tree, whose first row has `depth` 0 (§1). A narrow of
a token that has an `act` changes neither count, so it has a bound of its own:
at most 8 in a row in one node, each narrowed from the one before, and the
ninth is `invalid_request`. A renewal or a refresh starts that count again. A
narrowed token can be narrowed again only while its `aud` still names an agent
type, since a leaf narrows no further (§3).

### 5. Purpose — one RFC 9396 type, narrow-only

QAuth's first RAR support is one type, `https://schemas.qauth.dev/agent-task/v1-rc.0`,
carried in `authorization_details` on the authorization request (root), in
the spawn assertion (child), in the token response (RFC 9396 §7), in the JWT
filtered to the audience (§9.1) and in introspection (§9.2):

```json
{
  "type": "https://schemas.qauth.dev/agent-task/v1-rc.0",
  "purpose": "Open the release PR",
  "task": "pr-open",
  "caused_by": "<parent jti, written by QAuth>",
  "locations": ["https://git.example.com/acme/widgets"],
  "actions": ["contents:read", "pull_requests:write"]
}
```

The `locations` and `actions` above are a git host's, as the worked example.
Each credential adapter defines the strings it maps to its upstream (§9).

`purpose` and `task` are recorded, displayed and never evaluated. Version 1
of the type, the `/v1` that ends its URI, says so: `task` is free text, a
label shown to people and never a policy input (decision 2). Both are
client-authored at the root and model-authored at every hop, so they are
data, never markup or policy (RFC 9396 §12: the AS MUST sanitise
`authorization_details` against injection). The type bounds them: `task` ≤ 64
bytes matching `^[a-z0-9][a-z0-9-]*$`; `purpose` ≤ 200 bytes of printable
Unicode (NFC, no C0/C1 controls, no bidi overrides); anything else is a field
with an invalid value for the type and is refused with
`invalid_authorization_details` (RFC 9396 §5). Every render escapes them —
the consent page through the `html` tag that already guards the client name
and homepage (#112, `apps/auth-server/src/app/routes/ui/consent.ts:194`), the
dashboard the same way — and the consent page shows `purpose` in a box
attributed to the client ("The application says: …"), below the operator's
scope descriptions, never inline with them. Logs write both as JSON string
values, never interpolated into a line. `caused_by` is **written by QAuth**
— the parent's `jti`, absent at the root — and a client-supplied value is
rejected with `invalid_authorization_details`, so a hijacked child cannot
write a parent it likes into its own row. `locations`
and `actions` are RFC 9396 §2.2 common fields, sets of exact strings, and a
child may request only a subset of its parent's —
`invalid_authorization_details` otherwise (§6). RFC 9396 defines no comparison
algorithm (§6.1); this type defines set inclusion by exact match and nothing
cleverer. Every other `type` is rejected, not ignored —
[ADR-011](./011-enterprise-managed-authorization.md) gate 15's posture — and
the ID-JAG consume path keeps refusing `authorization_details` outright.
`authorization_details_types_supported` joins AS and resource metadata.

**Two bounds come from outside the chain.** Each agent type has
`registered_rights`: per credential adapter (§9), the `actions` the type may
ever hold and, optionally, the `locations` it may ever name, exact strings
compared as above. It is operator-set in the seed manifest like
`max_agent_mode` and never through DCR, CIMD or the developer API; once the
realm file and the admin API carry it, as they carry `max_agent_mode` and
`spawn_allowlist`, a write is a security operation (ADR-019 Decision 7). An
adapter the column
does not name gives the type no rights there, so a type nobody provisioned
holds none. Every mint checks it — the root at `/authorize`, a spawn or a
narrow at GATE 4d (§4), an elevation (§14) — and the STS checks it again at
every vend (§9). At the root, `locations` and `actions` are client-authored,
and the consent screen is not their only bound: a root whose rights exceed
its type's `registered_rights` or, when it names an agent, that agent's
`root_ceiling` (§13) is refused at `/authorize` with
`invalid_authorization_details` and never reaches the screen. What passes is
rendered there in full (§11).

### 6. Revocation — by `tree_id` and by `jti`, cascading, with a written window

Revocation walks the ledger: revoking a `jti` marks its node and every
descendant node `revoked_at` and writes each live `jti` into the existing Redis
denylist with its remaining TTL (`revokeJti`), so the hot path —
`isJtiRevoked` on `requireJwt` (`apps/auth-server/src/app/app.ts:330`) and
introspection — stays a Redis lookup. The walk and a mint must not race. A
mint (root, spawn, narrow or renewal) inserts its row in a transaction that
first locks its parent's ledger row (`SELECT ... FOR UPDATE` on `parent_jti`)
and refuses when that row carries `revoked_at`: `invalid_request` on an
exchange (RFC 8693 §2.2.2), `invalid_grant` on a refresh. GATE 3a already
refuses a denylisted subject (§4), but denylist writes follow the walk's
commit (below), so this lock and GATE 3d's `revoked_at` check stop a marked
parent from renewing or spawning in between. The walk marks top-down: it
updates a node's `revoked_at`
before it reads that node's children, so a mint holding the parent's lock
either commits before the mark (and is then found as a child) or reads the
mark and refuses. Denylist writes run after the ledger transaction commits.
If any `revokeJti` write fails, the request answers 503 with `Retry-After`
(RFC 7009 §2.2.1: the client "must assume the token still exists and may
retry"), and a repair job replays the denylist from rows whose `revoked_at`
is set and `expires_at` is in the future; the ledger, not Redis, is the
source of truth. Introspection reports `active: false` when the row carries
`revoked_at`, whether or not the denylist has caught up. Revoking a `tree_id`
revokes the root, its whole tree and the refresh-token family the grant
issued. Revoking the root node's `jti` is revocation of its `tree_id`: the refresh
family goes with it, so the root cannot refresh into the same node. RFC 7009
§2.1 explicitly permits a policy-defined cascade to "related tokens and the
underlying authorization grant"; this is that cascade.

Who may revoke, and how: the token's own client over `POST /oauth/revoke`
(RFC 7009, unchanged, now cascading); the **session owner** (the ledger row's
`user_id`, from the portal) and a **live node of the same tree** over a
QAuth-defined identifier API, `POST /api/agent-sessions/{tree_id}/revoke` and
`POST /api/agent-tokens/{jti}/revoke` — RFC 7009 takes the token string, not
an identifier, and a parent never holds its child's token, so no RFC 7009
request can cut a subtree. Over the identifier API a node proves its place
by authenticating as its agent type _and_ presenting one of its own
unrevoked DPoP-bound node tokens for the same `tree_id` with a DPoP proof; the
target must be that node or a descendant of it (`tree_id` revocation requires the
root node, the row whose `instance_jkt` is the root's). _Amended 2027-01-02 (#1712):_
a node's routes are `POST /agent/v1-rc.0/sessions/{tree_id}/revoke` and
`POST /agent/v1-rc.0/tokens/{jti}/revoke`, and the root node is the one with the root
row's `node_id`. Client authentication
alone never suffices: a `client_id` names a type (for example `claude-code`) shared by
every user and every box of that type, so the rule at
`apps/auth-server/src/app/routes/oauth/revoke.ts:164` — today only the agent
named on the token can revoke it, by `client_id` — cannot be carried over to
identifier-keyed revocation without letting any instance of the type kill
any user's tree. `tree_id` and `jti` are public (§2) and confer nothing. Foreign
identifiers, identifiers outside the caller's subtree and a same-type tree
whose keys the caller does not hold answer 200 and revoke nothing. The
session owner also has a kill switch, `POST /api/agent-sessions/revoke-all`:
it revokes every live tree the user rooted, each by the walk above. Only the
owner may call it, never a node, and it asks for no step-up, because an
emergency stop must not wait (decision 1). Each call records its time as the
user's last revoke-all, which §1 checks for a subject token with no
`tree_id`.

The revocation window equals the access-token lifetime, so that lifetime is a
policy parameter: a profile row consulted through `resolveEnvironmentPolicy`
(`apps/auth-server/src/app/helpers/environment-policy.ts:248`),
[ADR-008](./008-environment-aware-authorization.md) style —
`agentAccessTokenLifespan`, **300 s** in `production` and `staging`, 900 s in
`development` — applied to every token in a tree, root included, still capped
by the subject's remaining life; the 900 s `ACCESS_TOKEN_LIFESPAN` and 8 h
`DEV_ACCESS_TOKEN_LIFESPAN` are for humans' apps. A leaf for a resource that
declares a written revocation window is capped at that window, in every
environment. The operator lists such a resource with its cap, as
`AGENT_BEARER_LEAF_RESOURCES` is set, and a listed resource's cap defaults to
300 s; the leaf lives for the shorter of the cap and
`agentAccessTokenLifespan`. _Amended 2027-01-01 (#1703):_ the cap is for a node's
token that names the resource too. An OS-level authority manager is such a resource
(§10): its cap is the number that manager writes down as its window.

That window is QAuth's; a resource server's own cache comes on top of it. A
resource server that verifies a token locally accepts it until its `exp`,
whatever it caches. One that introspects and caches the answer accepts a
revoked token for as long as the answer is cached. QAuth's standard for
resource servers (`apps/docs-site/src/content/docs/operate/token-checks.md`)
verifies locally on reads and introspects on writes and irreversible actions,
with an answer cached at most 60 s and never past the token's `exp`: a read
sees a revocation within the token's lifetime, a write within 60 s. A
resource server that receives the `session-revoked` stream below shortens
either window: on the event it drops what it cached for the subject.

QAuth already emits CAEP `session-revoked`
(`https://schemas.openid.net/secevent/caep/event-type/session-revoked`) as an
SSF 1.0 transmitter (`libs/server/ssf`) — `/.well-known/ssf-configuration`,
streams per SSF §8.1.1, push delivery (RFC 8935) for receivers that serve an
endpoint and poll delivery (RFC 8936, #1659) for those that cannot, the broker
among them. This record adds two subjects to it, the `tree_id` subject and the
`jwt_id` subject. Their events carry
`event_timestamp`, `initiating_entity` (`user`
| `admin` | `system`) and `reason_admin`. For a tree the subject is an SSF §3.3
`complex` subject whose `session` member is `{ "format": "opaque", "id": "<tree_id>" }`
and whose `user` member is `iss_sub` — RFC 9493 §5 forbids a format from saying
what kind of thing it names; the `session` member is the registered way. For a
subtree the subject is `jwt_id` `{ iss, jti }` naming the token at the
subtree's root, a QAuth reading of the event for a partial session, stated as
such. Receivers use it to shorten the window; nothing depends on it. The
broker, a local daemon behind whatever NAT the developer box sits on, serves
no push endpoint: it polls its stream (RFC 8936) and, poll or not, learns a
revocation from its own traffic — a renewal re-spawn (§4) or a vend (§9)
refused for a revoked row — within one lifetime.

**The dead-man switch** is not QAuth's and is not a connection: no process on
the CLI leg holds one — hooks, a platform-CLI shim, the git helper and a
harness's header hook are one-call processes. It is a pidfd: at binding the
broker holds a `pidfd_open` on the node's pid (§12; the harness adapter
contract has each node kind's registration). The pidfd turning readable is
the node's death — exit
or kill, however delivered — on which the broker revokes the subtree (a
ledger walk, if QAuth is reachable, under the node's key or its parent's
before discarding it; if QAuth is unreachable then, the subtree runs to its
lifetime, the fail-open window already named) and, reachable or not, stops
signing for that key and deletes every platform credential it cached for the
node, by the upstream's own deletion call (for `github`,
`DELETE /installation/token`; §9). Same rule as a connection-lifetime grant
at an OS-level authority manager (§10), on process liveness instead of a
wire. Honest limit: when
the broker itself dies — crash, `kill -9`, reboot — nothing is revoked and
nothing is deleted until expiry: QAuth leaves 300 s, a vended platform
credential the rest of its upstream lifetime (an installation token's hour,
for `github`). The broker keeps its live `tree_id`s (identifiers, not
secrets) in `$XDG_STATE_HOME/qauth-broker/tree-ids` and names them on its next
start; with its keys gone it cannot cut them itself (type authentication
alone revokes nothing, above), so the session owner's revoke-by-`tree_id` from
the portal is the remedy.

### 7. Telemetry — action events into QAuth, from resources and from the agent's own side

QAuth exposes an RFC 8935 push endpoint, `POST /events/push`, accepting SETs
(RFC 8417, `typ: secevent+jwt`) signed by registered transmitters — a
resource-guard host as a resource client and a validator, each an `oauth_clients`
row whose `jwks` verifies its SETs — and by the broker for the node whose
action it reports, which signs with that node's own DPoP key and never with
the type's registered key (below). SSF stream
management is not required inbound in the first slice; RFC 8935 stands alone
and SSF layers on later. One event type,
`https://schemas.qauth.dev/secevent/agent-action/v1-rc.0`, with members `action`,
`resource`, `decision` and optional `tool`, `arguments_digest`, `outcome`;
`toe` and `txn` are top-level SET claims (RFC 8417 §2.2), `txn` correlating
the SETs of one tool call; the subject is `sub_id` in the `jwt_id` format
naming `iss` and `jti` (SSF 1.0 §3.5). The endpoint verifies the SET, then
looks the subject `jti` up in `agent_token_ledger` and refuses (400, one
audit line) unless the row's `aud` contains an identifier the transmitter is
registered to report for — the resource identifiers listed on its
`oauth_clients` row (`event_audiences`, operator-set, the same identifiers
`AGENT_BEARER_LEAF_RESOURCES` names) for a resource-guard host or a validator —
so a transmitter may report only on tokens minted for it. A broker SET names
the node's type as `iss`, carries the node's public key as its `jwk` header
and an `events` claim but no `cnf` or `htm` (§4), and is accepted only when
that key's thumbprint equals the subject row's `instance_jkt` and the node has
`revoked_at IS NULL`. So a node reports only on itself, and a type key, of
which every box of the type holds one (T2), is never accepted as a SET
signer. An unknown `jti` is refused the same way. It never
reads the token itself. `agent_actions` is keyed by the SET's `jti` scoped to
the transmitter (RFC 8417 §2.2: unique within a feed; a duplicate is
acknowledged and dropped; _amended 2027-01-02 (#1678):_ and to the key that signed
it, where that is a node's), records the transmitter's `client_id`, and is
indexed by the subject `jti`; a SET whose `iat` is older than
`AGENT_EVENT_WINDOW` (default 300 s) is refused. Emission is asynchronous
and best-effort. The dashboard's tree is the ledger joined with
these rows, streamed live from the portal (`GET /api/agent-sessions`,
`GET /api/agent-sessions/{tree_id}` and `/{tree_id}/events` over server-sent events).
_Amended 2026-12-31 (#1674):_ the live stream and `/{tree_id}/events` are in
v0.6. In v0.5 the owner's page reads the tree and is refreshed.

**Agent-side transmitters.** _Amended 2026-12-31 (#1674):_ In v0.6, with
`agent_transmitters`, the one-hop subject rule and `source: agent`. v0.5 stores
events of resources and brokers only.

The roster above is the operator's. An agent's
owner (§13) runs things beside the harness that see what the resource never
does — a loopback proxy that knows which model actually served a request, a
runtime that knows why a step was taken, a git hook that knows which commits
left the box — and QAuth takes their events on the same endpoint under the
same rule, with two additions. First, the owner, not only the operator, may
register a transmitter: an `agent_transmitters` row keyed by the `agents`
row it reports for, holding a `jwks` and the `event_audiences` it may name,
created through the owner's portal or the developer API with the same
ownership check ADR-012 uses for clients; the owner is the responsible party
for what it sends. Second, the subject check is widened by one hop: an
agent-side SET is accepted when the subject `jti`'s ledger row belongs to a
tree whose root `agent_id` is the transmitter's agent. It is still refused
for any `jti` outside that agent's trees, and it is still a claim: every
member an agent-side transmitter writes lands in `agent_actions` with
`source: agent`, is shown apart from the other rows, and is never an
input to §8. `agent_actions.source` is one of `resource` (a resource-guard host
or a validator), `broker` (the broker's vends and its push report, §9,
signed with the subject node's own key: that node's report, shown as
"reported by the node", never as a resource's observation) and `agent` (an
owner-registered transmitter); the dashboard labels all three. Registration is by out-of-band exchange of the transmitter's
public keys and the push URL — RFC 8935 alone. SSF stream management (SSF 1.0
§7, §8) is receiver-initiated: the receiver reads the transmitter's
`/.well-known/ssf-configuration` and creates the stream there, which a
daemon on a laptop behind NAT cannot serve. A transmitter-initiated
registration and an `agent-action` event type are what QAuth would take to
the Shared Signals WG, which is extending SSF and CAEP toward agentic use
cases; until either exists the out-of-band row is the mechanism, and the
event URI stays QAuth's. It ends in its version, `/v1-rc.0` until 1.0.0, as
ADR-018 §5 requires of every QAuth-defined identifier, so a standard event type, if one
appears, sits beside it without breaking 1.x.

**The agent on a stored row, and the members that name a model.** Every
`agent_actions` row gains an `agent_id` column that QAuth fills from the
subject `jti`'s ledger row; it is not an event-type member, and a SET that
carries an `agent` member is refused (the `caused_by` rule, §5). Two
optional members join the event type. `model` — the model identifier the
transmitter reports for the request the action came from, a string ≤ 128
bytes matching `^[A-Za-z0-9._:/-]+$`, bounded like `task` (§5). `reason` —
the transmitter's free text for why the step was taken, bounded exactly as
`purpose` is (§5, ≤ 200 bytes of printable Unicode) and rendered exactly as
`purpose` is: escaped, in a box attributed to the transmitter, never inline.
`model` and `reason` are recorded, displayed and never evaluated (T6, T7): a
model name reaches QAuth only as a harness's or proxy's report of itself —
the harness hooks expose a model only at session start and on a switch, and
a loopback proxy sees the model on the wire — and QAuth has no way to check
it. The dashboard shows them under "reported by the agent", beside and never
inside the ledger's "verified" column, and introspection never returns them.
The one model fact QAuth does hold is which agent _type_ minted the token,
which is the `client_id` and always was.

### 8. Decision API — AuthZEN 1.0, off the hot path

_Amended 2026-12-31 (#1674):_ In 1.x. The broker and the guard decide on claims
alone in 1.0.

QAuth exposes an OpenID AuthZEN 1.0 evaluation endpoint,
`POST /access/v1/evaluation` (and `/access/v1/evaluations` boxcar), discovered
at `/.well-known/authzen-configuration` (§9.2, §10.1), PEPs authenticated as
QAuth clients (§11.2). Requests follow the COAZ-MCP binding's default
`tools/call` mapping (§7.1): `subject` is `type: identity` with `id` the
token's `sub`, `context.agent` the token's `client_id` — the binding's §11.2
puts the agent in context so user and agent trust are evaluated independently
— and a QAuth property `context.qauth` carries `tree_id`, `jti`, `jkt`, `act` and
`depth`, filled from the ledger when only `jti` is supplied.

The fast path stays offline: resource-guard, the validator and the broker decide on
claims. Where an operator configures a PDP, the broker asks at vend time,
resource-guard optionally per tool call, and harness hooks as advice; a PDP can
only refuse what the claims would allow, never allow what they refuse —
enforced at QAuth: the evaluation endpoint first evaluates the claim ceiling
from the ledger row (`scope`, `aud`, `authorization_details`, `revoked_at`)
and answers `false` when the claims refuse, whatever the policy says, so a
PEP that forgets to check the claims cannot be widened by the PDP. PDP
unreachable ⇒ existing credentials run to expiry, new vends refuse. AuthZEN's
Access Request and Approval Profile (Draft 1) is the shape of a requestable
denial: a `false` decision carrying `context.access_request` (§7), and an
approval that expires at `approved_until` (§12). It leaves binding an
approval to OAuth token issuance to a profile; §14 is that binding on
QAuth's side, with CIBA as the wire. The evaluation endpoint does not
return `context.access_request` yet.

### 9. CLI — `qauth-broker` and a QAuth-side STS; the credential is the gate

`qauth-broker` is a local daemon on `$XDG_RUNTIME_DIR/qauth-broker.sock`: the
OAuth client role for the CLI leg — it holds the client credentials
(`private_key_jwt` keys, never a secret, §4(e)) of every agent type that
host runs and authenticates to QAuth as the type of the node it is acting for, the
session's main-agent type at the root, the child's type on a spawn (§4(e)),
never as a client of its own; there is no broker entry in the seed manifest
— the key custodian (§3), the maker of spawn exchanges (§4) and the
credential vendor. It attributes callers as §12 says.

The credential vendor works through **adapters**. A credential adapter is the
part of the QAuth-side STS that vends one kind of upstream credential for a
node, and the part of the broker that holds and deletes it. ADR-016 calls the
same thing a vendor kind. A vend names its adapter in the route,
`POST /api/credentials/{adapter}`. An adapter that mints a narrowed credential
follows these rules: the node's DPoP-bound leaf for that resource and its
proof; a ledger check, which refuses a token with no row (§2); a ceiling
taken from the token (T4) and bounded by its type's `registered_rights`
(§5); explicit resource and permission lists upstream, where an empty list
refuses the vend rather than omitting the parameter; a refusal whenever an
upstream read the vend depends on fails, answers not-found or is
rate-limited; the upstream app identity's private key held QAuth-side,
never on the box (§13); a binding that belongs to the token's own agent and
whose `adapter_ref` is assigned to that agent's current owner at the vend
(§13); and a log row per vend.
`github` is the first adapter. ADR-016 adds a weaker kind for a platform that
cannot narrow, the pass-through leg, and states what it gives up. A git host
is the worked example, and no rule here depends on it. Another platform
enters by adding an adapter, not by changing a rule. The bullets that name
GitHub, `gh` or PostgreSQL below are examples.

- **Example adapter, `github`** — installation tokens are minted by the
  QAuth-side STS at `POST /api/credentials/github`, presented with the node's
  DPoP-bound leaf for that resource and its proof (a bearer node token until
  P1a). QAuth verifies the proof, reads the ledger row (not revoked; no row
  refuses), restricts `repositories` ⊆ the token's `locations` and
  `permissions` ⊆ its `actions`, both within the type's `registered_rights`
  — until §5 lands, that column alone is the per-type policy,
  octo-sts-shaped — and mints with the upstream app identity's private key
  (for the `github` adapter, the GitHub App's), which lives QAuth-side (§13)
  and never on the developer box; Chainguard's octo-sts is the prior art and
  an interim option. It always sends an explicit resource list and permission
  list, because a platform may read an omitted list as everything (for
  example, GitHub grants every permission the installation holds when
  `permissions` is omitted), so an empty `actions` refuses the vend. For an agent's identity it vends only
  for an installation on an allowlisted account, and only from the binding
  of the ledger row's own `agent_id` (§13); a tree with no agent named mints
  only from the per-organisation identity of decision 4. Once P1a lands the
  STS accepts `Authorization: DPoP` only, checks `htu`/`htm`/`ath` and `aud` =
  its own identifier exactly, and
  refuses to start if its identifier appears in `AGENT_BEARER_LEAF_RESOURCES`:
  the one endpoint family that turns a 300 s sender-constrained token into a
  longer-lived unconstrained credential never accepts a bearer, on any
  adapter's route. The broker caches each node's credential for its upstream
  lifetime (for `github`, one hour) and deletes it at node end and the moment
  it learns of revocation (§6), by the upstream's own deletion call (for
  `github`, `DELETE /installation/token`), so a QAuth outage blocks new vends
  only; until it learns, the upstream lifetime is the window. An adapter whose
  upstream has no deletion call says so in its description, and its
  credential's lifetime is the window.
- **git** — a credential helper, injected into the node's environment as
  `GIT_CONFIG_COUNT=3`, `GIT_CONFIG_KEY_0=credential.helper` /
  `GIT_CONFIG_VALUE_0=` (the empty value resets the helper list, so no
  inherited `store`, `osxkeychain` or `libsecret` helper from the user's
  system or global config ever sees the node's credentials),
  `GIT_CONFIG_KEY_1=credential.helper` /
  `GIT_CONFIG_VALUE_1=!qauth-broker git-credential`, and
  `GIT_CONFIG_KEY_2=credential.useHttpPath` / `GIT_CONFIG_VALUE_2=true`,
  answers `get` with the node's cached credential for that remote (from the
  remote's adapter; for `github`, the installation token) and
  `password_expiry_utc`, so git drops it at expiry, and answers `store` and
  `erase` as no-ops: git sends `approve` to every configured helper after a
  successful push, and `password_expiry_utc` only makes `fill` skip an
  expired password — it does not stop a durable helper from persisting the
  token, so the reset is what keeps the token out of the user's credential
  store and the user's own pushes off the agent's platform identity.
- **Platform CLIs (example, the `gh` shim)** — a shim for a platform's own CLI
  on the agent's `PATH` execs the real CLI with its token and config-directory
  variables pointing at a fresh, empty per-node directory in the child's
  environment only. Example, `gh`: the variables are `GH_TOKEN` and
  `GH_CONFIG_DIR` (an empty _value_ is treated as unset and falls through to
  `~/.config/gh`), so the user's stored `gh` login is never touched. The shim
  sets `GH_PAGER=cat` and refuses `gh auth token` and
  `gh auth status --show-token` — UX, not custody, by this section's own
  rule: the token is still readable from the child's environment and from
  `git credential fill` (T2).
- **Precondition, not enforcement** — the shim and the credential helper are
  conveniences, not the gate: the real CLI by absolute path reads whatever
  login the uid holds (example: `/usr/bin/gh` resolves `GH_TOKEN`, then
  `hosts.yml`, then the keyring), and a `git push` to an SSH remote never
  consults a credential helper. **The CLI gate holds only when the agent's uid
  carries no ambient credential the broker did not vend** — no stored
  platform-CLI login in its config directory or the keyring, no
  `~/.git-credentials` or stored credential helper for the platform's host,
  no SSH key the platform accepts, no `~/.pgpass` (the `psql` example below),
  no platform token variable in the inherited environment (for GitHub: a
  `gh auth login` in `~/.config/gh`, a stored credential for github.com, an
  SSH key GitHub accepts, `GH_TOKEN` or `GITHUB_TOKEN`) — which on a
  developer box means the agent runs as its own uid or the user's login is
  removed from that uid. The broker checks for these at session binding (the
  harness adapter's session registration) and refuses to bind, with the
  reason logged, while any is present. An operator who runs agents at their
  own login has no first gate on the CLI leg.
- **Provenance** — a `prepare-commit-msg` hook and, for a platform CLI the
  broker shims, a pull-request-creation passthrough (example: `gh pr create`)
  append `QAuth-Session: <tree_id>/<jti>` to commits and PR bodies: a
  pointer to the ledger row, not a proof — both identifiers are public and
  confer nothing (§6). A platform may attribute a vended credential's
  activity to the platform identity and record no token identifier (GitHub
  does so for an installation token, attributing it to the App's bot), and
  then the trailer is the only platform-side key; the proof is the STS log
  row it names. Where the
  tree roots in an agent principal (§13) the broker also sets
  `GIT_AUTHOR_NAME`/`GIT_AUTHOR_EMAIL` and `GIT_COMMITTER_*` in the node's
  environment from the agent's binding for that platform — the platform
  identity's login and the platform-assigned attribution address, which QAuth
  records on the binding at provisioning (for GitHub, the App's bot login and
  its `<id>+<slug>[bot]@users.noreply.github.com` address) — so a commit the
  agent wrote is authored
  by the agent, and the hook adds `Model: <model>` from the node's reported
  model (§7, a report) and an `Agent:` line. That trailer carries the
  agent's `agent_id` and its `handle@issuer-host` form (ADR-016 §5), with a
  version marker (decided 2026-10-09, ADR-016 question 5). The broker writes
  no `Signed-off-by`, `Reviewed-by` or `Assisted-by` line and refuses a commit
  message that carries one from the node: the first two certify a human's
  act and only a human adds them at review or merge; the third means a
  human wrote the code with an agent's help, the kernel's `Assisted-by:
  AGENT:MODEL` convention (`Documentation/process/coding-assistants.rst`,
  merged April 2026), and never appears on an agent-authored commit. A
  `pre-push` hook reports the pushed commit hashes to the broker, which
  emits them as one §7 SET (`action: git-push`, `resource` the repository,
  a `commits` member listing the hashes, signed with the pushing node's own
  key and stored as `source: broker`, that node's report) so the
  owner's own systems can resolve
  a hash to a node; a squash- or rebase-merged hash is the git host's, not
  the agent's, and resolves through the merged pull request instead. Every
  line of it is a claim where it lands (T7); the ledger row it points at is
  the fact.
- **Example resource adapter, PostgreSQL (`psql`).**
  _Amended 2026-12-31 (#1674):_ In 1.x, with P4. A resource adapter
  presents a leaf in the form its resource accepts, and this one is an
  example, not core. libpq's built-in OAuth flow is device-code only and
  `psql` has no
  authdata hook, so the broker ships a preloaded library (or a thin
  `qauth-psql` wrapper) that installs `PQsetAuthDataHook` and answers
  `PQAUTHDATA_OAUTH_BEARER_TOKEN` with a single-audience leaf (`resource` = the
  database's identifier, lifetime `agentAccessTokenLifespan` per §6 — 300 s in
  production) minted by narrowing. `qauth_pg_validator`, a
  PostgreSQL 18 `oauth_validator_libraries` module, checks `iss` and `aud`
  exactly, `exp`, `typ` `at+jwt`, `token_use`, HBA `scope` ⊆ token scope,
  `locations` ∋ this database, `actions` ∋ the requested role, and maps
  `authn_id` = `sub` with `delegate_ident_mapping=1`; keys come from a JWKS
  cached under ADR-019 Decision 9's rule, at most 5 minutes, so a shorter
  outage never blocks a connection whose key is known; it never
  logs a token and posts its SET from a worker, not inside `validate_cb`. It
  consults no denylist and cannot kill a live backend on revocation: a revoked
  leaf opens new connections and keeps existing ones until `exp`, and a
  retired or emergency-retired signing key validates until the JWKS cache
  refreshes, at most 5 minutes later — the leaf's
  lifetime (§6) and a short cache TTL are the window, as PostgreSQL's own
  validator guidance says for offline validation.
- **MCP** — a proxy that attaches `Authorization: DPoP` and the per-request
  proof for MCP servers whose resource-guard verifies DPoP, since some harnesses'
  MCP clients send Bearer only (for example, Claude Code's does; §3). The
  proxy is a
  `stdio` MCP server
  (`qauth-broker mcp-proxy --type <agent_type> --url <upstream>`) spawned by
  the harness, so it is a child of the session process and the broker
  attributes it by `SO_PEERCRED` and ancestry like any other caller; it never
  listens on loopback. _Amended 2026-12-31 (#1674):_ the loopback listener
  below, with its secret per node, is in v0.6. In v0.5 an MCP server's calls
  join the tree through the `stdio` proxy only.
  Where only a URL can be configured (an SDK-built
  agent's `http` server, or a harness's header hook such as Claude Code's
  `headersHelper`, in P3), the broker listens on a random loopback port
  and requires a per-node secret in a request header that it writes into that
  node's server definition (`headers`); a request without the node's secret is
  refused, and the listener resolves its caller as the socket does (§12). A
  path or a header naming the agent type is routing, never
  attribution, and picks only among the types the caller's node may spawn
  (§12).

**The credential is the gate; hooks are UX** (the Alternatives table;
[Harness adapter contract](#harness-adapter-contract)). The broker **must
log**, per vend:
`tree_id`, `jti`, `client_id`, `cnf.jkt`, pid,
uid, ancestry to the bound node (and the bound node's pidfd/start time), the
executable and subcommand (never arguments), the resource and permissions
requested, what was vended (an opaque credential id and the upstream grant's
identifier — for `github`, the `installation_id` — never the credential), the
PDP answer if asked (in 1.x, #1674), issue and
delete times, exit status, and every refusal with its reason — `purpose` and
`task` as quoted JSON strings, never interpolated (§5). Uses of a vended token
are not logged — vends, subcommands and deletions are; the platform's audit
log is the record of use, attributed to the platform identity (example:
GitHub's, to the App). The STS logs the same, keyed by
`jti`; each vend emits the §7 SET.

### 10. OS-level authority managers — the composition rule

An **OS-level authority manager** is a local component below QAuth that
verifies QAuth tokens and enforces grants on the machine. A token is a ceiling
on what may be petitioned there, never a grant. The manager sits on the
actuation path, and QAuth does not. The QAuth token is one credential type
among the manager's own peers. Vitrin is one such manager, and the worked
example; it is not the only one. What QAuth promises, proposes and must not
claim is in
[OS-level authority manager composition](#os-level-authority-manager-composition).

_Amended 2026-12-31 (#1662):_ a leaf for such a manager stays bound to its key,
although the manager has never heard of DPoP and checks no proof. There
`cnf.jkt` is the name of the instance. The actor profile forbids a recipient to
read a bound token as a bearer for that reason, so this is a deviation (§3).

### 11. Consent — the tree ceiling on the screen

For an agent client the consent screen states that the client is an AI agent
— and, when the root names an agent principal (§13), which one: its
`display_name` and its owner's display name, each escaped by the same
`html` tag as the client name (§5), and its avatar, served from QAuth's own
origin at the fixed path §13 gives, so the person sees "Release bot, owned by
you" and not only a harness type's name such as "claude-code" — and shows the
ceiling of the tree
it may grow: the scopes with descriptions
(as of 2026-09-30, `agent:*` and `write:*` render raw), including the **union** of agent
modes the tree may use, since no mode implies another; the agent types it may
spawn — the client's operator-set `spawn_allowlist`, written into the root
token's `aud` beside the requested `resource` and the client's own `client_id`
so GATE 3c stays byte-identical; every other member of that `aud`, the
resources the tree may reach; the root's `locations` and `actions` from
`authorization_details` (§5), rendered from QAuth's typed record of the
request in the operator's part of the page — every string escaped, one per
line, grouped by credential adapter, never summarised by `purpose` or by a
count; the client-attributed `purpose` from
`authorization_details` (§5), in its own box beneath the scope descriptions
and those rights; the persistence rung, "may keep working until you revoke
it", with the date the root's refresh family expires, for a consent that is
remembered (below); the depth cap, `MAX_DELEGATION_DEPTH`; and, from the broker,
the `qauth_binding_code` its session shows (§1). One sentence says the
agent may delegate downwards within this ceiling and never beyond it. A root
whose `authorization_details` the screen cannot render in full is refused,
never shown in part; one beyond its type's `registered_rights` or its
agent's root ceiling never reaches the screen (§5). A root
that names an agent asks for that agent's root ceiling (§13) and never more:
scopes beyond it are `invalid_scope` and rights beyond it
`invalid_authorization_details`, at `/authorize`. The owner
raises that ceiling in the portal with a passkey, and the next root takes the
raised ceiling only through this screen (decision 17).
`spawn_allowlist` follows `max_agent_mode`: seed manifest only, never DCR,
CIMD or the developer API; once the realm file and the admin API carry it,
a write is a security operation (§5). Enrichment is conditional on the column:
`resolveAudience` (_Amended 2027-01-01, #1687:_ `spawnAudienceOf` beside it, in
`apps/auth-server/src/app/helpers/client-auth.ts`) adds the client's own `client_id` and its `spawn_allowlist`
to `aud` only for an agent client whose `spawn_allowlist` is non-empty. A
client with none — every DCR and CIMD client, every seeded type an operator
has not given an allowlist, and therefore every client in a default
deployment — keeps today's `aud` byte-for-byte, presents that token at its
resource as today, and can neither spawn nor narrow: a tree of one. An
allowlisted type's root always names at least itself, which is what lets it
narrow, and that root is the one the broker holds.

**A root without a refresh token.** _Amended 2026-12-31 (#1674):_ a consent that
is remembered gives a refresh token, and the screen shows the date its family
expires. The root can renew until that date, or until its `tree_id` is revoked.
Without a refresh token the tree ends with the root's token (#916,
`handleAuthorizationCode`, `apps/auth-server/src/app/routes/oauth/token.ts`).

Why `aud`, and why a separate column: RFC 8693 §2.1 defines `audience` as
"the logical name of the target service where the client intends to use the
requested security token" and gives an OAuth client identifier as an example
value; reading `aud` ∋ `client_id` as "who may present this at the STS" is
the splicing thread's rule, not RFC text, and it is what GATE 3c already
checks (the Alternatives table, `may_act`). Resource audiences (RFC 8707)
and STS presenters (RFC 8693) are separable, so the allowed-children set is
its own operator-set column beside the `audience` allowlist
(`libs/infra/db/src/lib/schema/core.ts:163`). The enriched root token is
multi-audience, which RFC 8707 §3 reserves for parties that trust
each other highly; every member here is the operator's own resource server or
agent-type registration, and the enriched root token is held by the broker
and never presented at a resource — every resource sees a single-audience
leaf. An agent root never takes the skip-consent fast path
(`canSkipConsent`, `apps/auth-server/src/app/helpers/consent.ts:77`), and
`prompt=none` for an agent root answers `consent_required` (decided
2026-10-06; ADR-015 decision 11). A `tree_id` is minted per
grant, not per screen, and by a code grant only when its screen showed the
persistence rung; §1's exchange rule is the one other source. A root grant
that names a dangerous scope
(`agent:exec`, `agent:admin`, any `write:*`, or a pass-through leg's
`<kind>:owner-token`, ADR-016 §4) also needs a fresh login in
`staging` or `production`: step-up rule 3 (`evaluateStepUp`,
`apps/auth-server/src/app/helpers/step-up.ts:266`) forces a fresh login
for the whole requested set unless the browser session's sign-in is inside the
realm's step-up window (`signIn.stepUp.freshSignInSeconds`, two minutes by
default), and only a `development` profile relaxes it. The default root type is
operator-defined (decision 7); a root type seeded with `exec`, as the example
there is, costs the user one login for each new root, and a read-only-only
root does not.

### 12. Harness — a node is a process

A node exists only where a process holds its own handle. The broker resolves a
caller by walking the `SO_PEERCRED` pid's parent chain to the first bound pid
— or, on a connection the broker issued as a spawn handle (below), to that
connection's node; a chain that reaches no bound node is refused and logged —
never attributed to the session — unless it is a session registration, which
starts a root, or presents a spawn handle (below). On every other
connection the broker takes the peer as a pidfd (`SO_PEERPIDFD`) or, on a
kernel without one, checks at each call that the process at the peer's pid
still holds the connection's other end; a peer that has exited resolves to
nothing, so a recycled pid never stands in for a caller. The session node is
bound like every other node: `qauth-broker login` opens a pidfd on the session
process (fallback: pid plus `/proc/<pid>/stat` start time, field 22), and
every binding — session, teammate, spawner-started child — is a pidfd or
pid+start-time pair, so a recycled pid never inherits a node, and the broker
unbinds a node the moment its pidfd signals exit. An in-process sub-agent
shares the session process and so shares the session node; that is the harness
limit, not a default. Which nodes a harness can bind, and which it cannot, is
in the [Harness adapter contract](#harness-adapter-contract), with the Claude
Code adapter (read 2026-09-21) as its example.

_Amended 2026-12-31 (#1669):_ The first broker supports one platform, and takes
nothing in a pidfd's place:

- **Supported platform.** Linux on x86-64 and arm64, with a kernel that has
  `pidfd_open` and `SO_PEERPIDFD`. macOS and Windows are not supported.
- **Checked at start.** The broker tries both calls when it starts, and refuses
  to start without them. It does not read the kernel's version number, because
  distributions backport. For information: `SO_PEERPIDFD` came with Linux 6.5.
- **No fallback.** The two fallbacks above are not built: the pid plus its start
  time, and the check that the peer still holds the connection's other end. So
  every binding is a pidfd, a teammate's in the example adapter too, and the
  broker takes a peer on its unix socket only as a pidfd. Both fallbacks stay in
  this record as an option for a later version.

**The broker places a new node; the caller does not.** A registration — of
a session, a teammate, a spawner-started child or a by-type key — carries
what only the harness knows. The broker decides the rest from what the
kernel tells it:

- **Parent.** A new node's parent is the bound node the caller resolves to,
  and the broker signs its spawn assertion (§4) with that node's key and no
  other. A lead, parent or session id that a request names is checked
  against that node, and a mismatch is refused and logged. A process that a
  request names must be one of these: the caller; an ancestor of the caller
  that is in the caller's own POSIX session (`getsid`), sits below the
  process of any node the caller resolves to, and is an ancestor of no other
  bound node's process and of no other registered session; or the caller's
  own child, passed as a pidfd (the spawner path).
- **Type.** The child's type must be in the parent type's `spawn_allowlist`,
  GATE 3d's rule, which the broker checks before it signs. A proxy's
  `--type`, a header or a hook's agent type picks among those types and adds
  none. The node it yields is a spawn by the parent, with its receipt and its
  ledger row (§2, §4).
- **Root.** A session registration starts a root (§1) only when its caller
  resolves to no bound node. Under a bound node it is a child registration
  under that node, except that on a host with one root per broker start a
  registration whose caller resolves to the root's own node joins it (§1). A
  resume rebinds a root only as §1 says. No path gives a process under no
  node a root's ceiling without the person's consent screen.
- **Outside the parent's process tree.** A child that does not descend from
  its parent's process — a teammate in its own terminal pane, a child under
  another uid or in a sandbox — binds only through a **spawn handle** that its
  parent's node obtained. The parent's call, resolved as above, asks for one
  naming the child type, which the broker checks as above. A handle binds once
  and lapses unless presented within 60 s; the registration that presents it
  binds its process, with a pidfd, under the node that issued it. The handle
  is a connected socket that the broker passes to the parent over `SCM_RIGHTS`
  and the parent leaves open in the child. Where the launch path keeps no
  descriptors, it is an opaque single-use value in the child's environment,
  which a same-uid process can read (T2), and never in a command line, which
  every user on the host can read. A child registration that presents
  no handle and resolves to no bound node is refused, never read as a root.
  Nothing else a child reads — a harness's team configuration, a log, another
  process's environment — is authority.
- **The socket.** The broker creates `qauth-broker.sock` with mode 0600 in
  the user's `$XDG_RUNTIME_DIR` (mode 0700) and refuses a peer whose
  `SO_PEERCRED` uid is not its own. A child under another uid or in a sandbox
  is never given the path and needs nothing under the parent's `HOME`: it
  reaches the broker only through the connected socket its spawner obtained
  as its handle, and every call on that connection resolves to the child's
  node, whatever the child's own ancestry says.
- **The loopback listener.** _Amended 2026-12-31 (#1674):_ In v0.6. In v0.5 an
  MCP server's calls join the tree through the `stdio` proxy only.
  The listener of §9 follows the socket's rules.
  It maps each connection to the process holding its other end through the
  kernel's socket table, refuses a connection it cannot map or whose uid is
  not its own, and resolves that process as above. It serves a request only
  when the per-node secret names the node that process resolves to or a
  node below it.

The residual, stated plainly: any process that reaches the broker under a
bound node — a same-uid descendant, or a holder of that node's connection —
can spend that node's ceiling, never a wider one; whoever reads an
unconsumed environment handle first can bind in the child's place, within
what the parent granted; and a same-uid process under no node — a node's
descendant that left its ancestry by a double fork among them — can ask for
a root, or for a resume of one, which reaches nothing until the person
approves its consent screen (§1, §11). The binding code helps the person
match a screen to a session but proves nothing, since a model can print any
code into its own session.

### 13. Agent identity — a principal with an owner, held by QAuth and asserted nowhere else

An **agent** is a new principal in the realm: neither a user nor a client
registration, but a durable record that a user owns and that a tree can root
in. It lives in a new table, `agents`: `id` (uuid), `realm_id`, `handle`
(unique within the realm, `^[a-z0-9][a-z0-9-]{1,62}$`, immutable once a
binding exists), `display_name`, `description`, `avatar` (a PNG QAuth
stores and serves at `/agents/{handle}/avatar.png` on its own origin, ≤ 512
KiB, decoded and re-encoded on upload so nothing but pixels survives — no
SVG, which can carry script, and never a URL QAuth would dereference on
render), `active`, `profile_visibility` (`public` | `private`, default
`public`), `root_ceiling` (the agent's default root ceiling: the scopes, and
per credential adapter the `locations` and `actions` (§5), that a new root
naming this agent asks for and never exceeds; the owner raises it in the
portal with a passkey, and the next root takes it only through consent, §11;
decision 17),
`owner_user_id` (a `users`
row, `onDelete: 'restrict'` — an agent never outlives its owner silently;
the owner deactivates or transfers it first), `created_at`, `updated_at`.
The owner is the person the SCIM Agent draft calls the responsible party,
and the only party who may edit the row, bind it to a platform, register a
transmitter for it (§7) or deactivate it. A harness's own `agent_id`
(a sub-agent instance, [Harness adapter contract](#harness-adapter-contract))
is a different thing with the same name and is never written to the ledger.
There is no email on an agent and
none is needed: [ADR-002](./002-identifier-abstraction.md) already made
email a credential, not an identity, and an agent has no credential of its
own — it acts through the harness types and keys this record already binds.

**Where it sits in the tree.** `sub` stays the human (§1); nothing here
touches the root invariant. The agent is named in the root grant: an agent
client that authorizes with `agent_id=<handle or uuid>` on the authorization
request roots the tree in that agent, and QAuth refuses the request
(`invalid_request`, audited) unless the row is active and its
`owner_user_id` is the authenticating `sub` — the consent screen then names
the agent (§11). The ledger's `kind: root` row records `agent_id`; every
descendant row inherits it unchanged as `tree_id` is inherited (§2); introspection
returns it in `qauth_delegation` as `agent`; revocation gains one more
identifier, `POST /api/agents/{id}/revoke`, which cuts every live tree of
that agent by the §6 walk and may be called by the agent's current
`owner_user_id` or a realm admin — not by a node, whose reach stays its own
subtree (§6). _Amended 2026-12-31 (#1674):_ a transfer is in v0.6. In v0.5 an
agent keeps its owner. A transfer (decision 10) revokes every live tree of the agent
by the §6 walk, so from then on the agent acts only under trees the new
owner roots; the old trees' rows keep their `user_id`. `act` is untouched:
`act.sub` remains the harness
type's `client_id`, because that is the actor identifier the actor profile
gives an OAuth client (draft-ietf-oauth-actor-profile-00 §5.2.1), its §13.10
wants the identifier durable, and the agent is not a client. A
grant with no `agent_id` is byte-for-byte today's grant: the column is NULL
and every consumer treats NULL as "no agent named".

**Retirement.** _Amended 2026-12-31 (#1662):_ an agent is retired by
`active: false`. Its `id` and its `handle` stay taken, so no later agent gets
either: draft-ietf-wimse-aims-01 §6 says that the identifier of a retired agent
"must not be reassigned to a different agent". That holds after its owner's
account is deleted too. The realm then keeps the handle alone (#1715).

**SCIM projection.** _Amended 2026-12-31 (#1674):_ In 1.x. The draft it follows
expired on 7 December 2026 without a successor. The `agents` columns stay as
named.

`agents` is served as the SCIM `Agent` resource of
`draft-wzdk-scim-agent-resource-00` (June 2026, individual, Informational) at
`/scim/v2/Agents`, schema `urn:ietf:params:scim:schemas:core:2.0:Agent`:
`agentUserName` ← `handle`, `displayName`, `description`, `active`, and
`owners[]` ← one value whose `$ref` is the owner's User resource. The draft
defines no avatar and no platform binding, so both go in a QAuth extension
schema, `urn:qauth:params:scim:schemas:extension:agent:1.0-rc.0`, with `avatar`
(a URI on QAuth) and `bindings[]` (below) — named as an extension, never as
a core attribute, and offered to the SCIM WG list as feedback on the draft.
The projection is read-only in the first slice; the developer API and the
portal write the row. QAuth has no SCIM endpoint today, so this is the first
one, scoped to this resource, `GET` only, authenticated as the realm's
developer API is.

**Bindings.** A binding is one row per (agent, platform) in
`agent_bindings`: `platform` (the name of the credential adapter, §9; `github`
first, others as their adapters are provisioned),
`external_id` (the platform's identifier for the identity that acts — on
GitHub, as the example, the _bot user's_ numeric id from
`GET /users/{slug}[bot]`, which is
what the `noreply` address carries, not the App id), `upstream_id` (the id of
the application or integration record that identity belongs to, where the
platform has one — on GitHub the App id), `external_login`, `external_email`
(the attribution address the platform assigns), `adapter_ref` (the reference
naming the upstream app identity and private key the adapter mints from for
this agent: a key in QAuth configuration, or one its owner uploaded; below,
§9), `proof` (how QAuth learned it; for
GitHub, the STS App's
own `GET /app` and `GET /users/{slug}[bot]` answers at provisioning),
`bound_at`. A column an adapter has no use for stays NULL; the adapter
defines what each column holds for its platform. The platform identity the
binding names is the one the adapter mints from. For GitHub the binding _is_
the STS App of §9: the App's slug
is the agent's public name on that platform, its bot login the author of
every commit and pull request the agent makes (§9, provenance), its App page
the place GitHub itself shows the owner account as the developer. One
upstream app identity per agent, then — for GitHub, one STS App per agent,
not one per organisation (decision 4 is amended below) — and its private key
stays where §9 puts it. The STS vends for that identity only on accounts the
binding's allowlist names, by account, and removes every other installation
of it (decided 2026-09-30; ADR-016 §2). Installation ids are read from the
platform, not configured. The avatar the platform
shows is the platform's (example: GitHub exposes no API to set an App's logo),
so the owner sets it by hand from the same file QAuth serves, and QAuth
records nothing about whether they did.

**Whose upstream identity a binding may name.** An `adapter_ref` belongs to
exactly one owner, and QAuth refuses, audited, a binding whose `adapter_ref`
is not assigned to the authenticating owner.

- **Assignment.** An `adapter_ref` is assigned in one of two ways. The
  operator's configuration entry for it names that owner's `user_id`. Or the
  owner uploads the upstream identity's private key through an owner route
  (ADR-015 §3's guard, a passkey approval per operation).
- **Upload.** QAuth stores an uploaded key envelope-encrypted under a
  per-realm key used only for this purpose, as ADR-016 §4 keeps the
  pass-through token, and no route returns it. `proof` is the platform's
  answer under that key (for GitHub, `GET /app`), so holding the key is the
  proof. Either way the key stays QAuth-side, never on the box.
- **The per-organisation identity.** The per-organisation identity of
  decision 4 is assigned to no owner, so no binding can name it.
- **Refused uploads.** An upload is refused, audited, when its key opens the
  per-organisation identity or any other upstream identity QAuth's
  configuration already holds (compared by `upstream_id` and `external_id`),
  as a binding naming such an identity is.
- **Uniqueness.** `agent_bindings` is unique on (`platform`, `adapter_ref`)
  and on (`platform`, `external_id`), so one upstream identity serves one
  agent. _Amended 2027-01-01 (#1654):_ the first is unique within the realm, as
  an `adapter_ref` names an entry of one realm's configuration. The second holds
  over the deployment.
- **At every vend.** The STS refuses a vend whose binding's agent is not the
  ledger row's `agent_id`, or whose `adapter_ref` is not assigned, at that
  vend, to the agent's current owner (§9); an uploaded key stays assigned to
  the owner who uploaded it. So after an operator reassigns the `adapter_ref`
  or the agent is transferred (decision 10), the binding mints nothing until
  one assigned to the new owner replaces it. Neither `proof` nor the
  allowlist stands in for this check: the platform's answers say which
  identity the key opens, not which QAuth user may use it.

**Public profile.** `GET /agents/{handle}` on the realm's public origin
serves the profile, unauthenticated: `display_name`, `description`, avatar,
the owner's display name, the bindings' `external_login`s, `active`, and a
fixed statement of what the page attests — that this agent is a principal of
this issuer owned by this person, and nothing about any commit, message or
action that names it elsewhere (T7). The same at `Accept: application/json`.
No `tree_id`, `jti`, node, scope, model or event ever appears on it; those are
the owner's and the realm admin's (§2, §6). An agent whose
`profile_visibility` is `private` answers 404, indistinguishable from a
handle that does not exist.

**What QAuth does not do here.** It does not provision the platform side —
create the upstream app identity on the platform (for GitHub, the App),
upload its logo, set an avatar on another platform — and it does not
verify what the agent says about itself on those platforms (T7). It does not
sign commits, evaluate a model name, or hold a memory, a runtime or a reason
for a step beyond the bounded `reason` member of §7. Those are the owner's
own systems, out of QAuth's scope and not specified here; QAuth's part is the
row, the binding, the profile, the tree that roots in it and the log that
names it.

### 14. Remote approval — a refused request the owner approves out of band

The ceiling is fixed at the root, and every hop can only narrow it (the
invariant). Sometimes the owner wants to lift it for one step. An agent
needs write access to one resource, once (on a git host, `contents: write`
on one repository). The owner is away from
the terminal and drives the session from a remote or mobile owner client,
such as a phone, with no shell and no SSH. This section lets the owner
approve that one step from there. It widens no token and no tree. It is
not a harness's own permission prompt: that prompt is the harness asking,
and hooks are UX (§9); this is the credential gate. It sits behind
`AUTHORITY_TREE_ENABLED` and its own switch, `REMOTE_APPROVAL_ENABLED` (default
`false`).

**Nothing that exists is widened.** A refusal stays a refusal. If the owner
approves, QAuth mints a separate token for exactly what was asked: an
**elevation leaf**. It is bound to the requesting node's key, it can
neither spawn nor narrow, and nothing below the node inherits it. The
invariant still holds for every token an exchange derives; an elevation is
bounded by its own approval, not by a parent.

**The flow.**

1. **Refusal.** A node asks for more than its ceiling: at the token
   endpoint (`invalid_scope` from GATE 4a,
   `invalid_authorization_details` from §5), at the STS (§9), or at a
   resource behind resource-guard (`403 insufficient_scope`). The broker sees the
   refusal. A GATE 4d refusal is final and leads to no request. No approval
   lifts a type's registered scopes (decided 2026-10-09, ADR-015 question
   4), and so none lifts its `registered_rights` either, 4d's other half
   (§4, §5). The owner's route to more is decision 17: raising the agent's
   root ceiling with a passkey (§13).
2. **Request.** If the node's token carries `agent:request` (below), the
   broker files an approval request: an OpenID CIBA backchannel
   authentication request (CIBA Core 1.0 §7.1), in poll mode — poll,
   because the broker sits behind NAT, the same reason §6 polls its SSF
   stream. The broker
   authenticates as the node's agent type and adds a DPoP proof under the
   node's key. It sends:
   - `login_hint_token` = the node's own DPoP-bound token. CIBA requires
     exactly one of its three hints and leaves this one's format to the
     deployment; QAuth defines it as the requesting node's token, which
     names the user, the `tree_id` and the node;
   - the delta asked for: `scope` (with the `openid` value CIBA requires)
     and one `agent-task` entry in `authorization_details` (§5) naming one
     resource — RFC 9396 §3 lists CIBA requests among the places
     `authorization_details` may appear;
   - `binding_message`: a short code the broker shows in the session, which
     the approval page shows too — CIBA's own purpose for it, a visual cue
     that interlocks the two devices;
   - `requested_expiry`: at most `REMOTE_APPROVAL_EXPIRY` (default 300 s);
   - `qauth_approval_duration`: `once` or `window` — what the agent asks
     for; the owner decides. CIBA lets a profile add parameters (§7.1).
3. **Notification.** QAuth notifies the session owner — the ledger row's
   `user_id`, never anyone else — through a channel the owner registered
   (decision 16): web push to the portal, plus an optional owner-registered
   webhook; never email. The webhook goes through the egress client of
   ADR-019 Decision 8, which checks its URL when the owner registers it and
   again at every delivery. A
   notification carries only the request id, the agent's handle and the URL
   of QAuth's approval page. It never carries an approve action: approval
   happens only on QAuth's origin.
4. **Approval page.** QAuth renders it from the typed request, never from
   the model's text: the agent (principal and type, §13), the session, the
   node, the exact delta, the resource and the duration asked. The node's
   `purpose` appears below, in the box attributed to the client (§5). The
   `binding_message` is shown for matching. The owner answers with a
   passkey: a WebAuthn assertion with user verification, whose challenge
   QAuth binds to this request. A live browser session is not enough. The
   choices:
   - **Approve once** — one elevation leaf for the one resource, with the
     `agentAccessTokenLifespan` lifetime (§6), or one STS vend.
   - **Approve for a while** — the owner picks the window: 15 minutes, one
     hour, or until the session's grant ends. A window never outlives the
     root's refresh family and never reaches a durable rung.
   - **Deny.**
   - **Deny and mute** — for this session, or for a chosen time. Further
     requests from that `tree_id` are refused with `access_denied` and notify no
     one.
   - **Always block** — a standing deny the owner sets for the same delta
     from this agent. It lasts across sessions, refuses like a mute, and is
     removed only in the portal.

   There is no "always allow" (decision 17). A lasting rise is the owner's
   change to the agent's root ceiling (§13), which the next root takes
   through consent (§11).

5. **Token.** After an approval, the broker's next poll at the token
   endpoint (`grant_type=urn:openid:params:grant-type:ciba` and the
   `auth_req_id`, CIBA §10.1, with a DPoP proof under the same key)
   returns the elevation leaf; until then it gets `authorization_pending`,
   and on a denial `access_denied` (§11):
   - `sub` = the user, `client_id` = the node's type, `cnf.jkt` = the
     node's key, `tree_id` and `act` = the node's;
   - scope and `authorization_details` = exactly the approved delta — not
     the node's scope plus the delta;
   - one audience, the resource; no refresh token.

   The ledger records it as `kind: elevation`, with `parent_jti` = the
   requesting node's token and an `approval_receipt`: the request id, the
   approved delta, the duration, the passkey's credential id and the time
   of the assertion. Any token exchange whose subject is a
   `kind: elevation` token is refused with `invalid_request`, spawn and narrow
   alike: the leaf is used where it was approved, by the node that asked,
   and nowhere else.

6. **A window.** While a window is open, the node renews its elevation leaf
   by a new CIBA request (step 2) for the same delta, under the same key.
   QAuth matches it to the open window and resolves it silently, with no
   notification and no passkey. The broker's next poll returns the new leaf
   (step 5). The match may reuse the canonical-request hash of ADR-019.
   No token exchange renews an elevation, so
   GATE 4a has no exception (decided 2026-10-09, ADR-015 question 5). The
   renewal is a new `kind: elevation` row under the same approval.
   QAuth accepts a renewal only in the last 60 seconds of the live leaf's
   lifetime. An earlier one is refused with `invalid_request` and notifies
   no one, so a node gets at most one leaf per leaf lifetime. A matched
   renewal does not count against `REMOTE_APPROVAL_BUDGET`, which caps the
   questions that reach the owner. It still needs `agent:request`, and a
   mute or an always-block refuses it like any request (decided 2026-10-09).
   The window ends at its time, when the node's process dies (the dead-man
   switch, §6), when the `tree_id` is revoked, or when the owner ends it from
   the portal. The §6 walk treats elevation rows like any other row.

**Asking is a scope of its own.** `agent:request` is the right to file an
approval request at all. It sits in the root grant like any other scope,
and the consent screen shows it (§11). An approval can never grant or
extend it, an elevation never carries it, and a child gets it only by
narrowing from a parent that holds it. A per-`tree_id` budget caps asking —
`REMOTE_APPROVAL_BUDGET`, operator-set, default three pending and ten an
hour — and no approval raises it. A renewal matched to an open window
asks no one and does not count (step 6). A node without the scope, over its
budget, or muted gets `access_denied`, and nobody is notified.

**Why a mute only denies.** In a chat client, "don't ask again" usually
means "allow from now on". Here it means "stop asking me". If it meant
allow, one tap would become a standing grant for whatever the agent asks
next — the approval-fatigue attack of T8. Repeated identical requests are
what "approve for a while" is for: it covers the same delta for the window,
so the agent has no reason to ask again. Decision 14 records the owner's
framing next to this default.

**Authenticators.** A passkey is the only accepted factor, in every profile
(decision 15): it is phishing-resistant and bound to QAuth's origin, so a
relayed link cannot capture it. No TOTP or other offline code is accepted:
a phishing page can relay one — NIST SP 800-63B-4 §3.2.5 says manually
entered OTPs "SHALL NOT be considered phishing-resistant" — and an agent can
type one into a form. A synced passkey is acceptable up to
AAL2 (SP 800-63B-4, Appendix B). No current standard lets the
authenticator itself show the request it signs — WebAuthn Level 1's
`txAuthSimple` extension is gone from Levels 2 and 3 — so what the owner
reads is the page QAuth renders, and the binding is QAuth's own: the
challenge is minted for this request and accepted for nothing else. A
wallet presentation bound to the request through OID4VP `transaction_data`
(OID4VP 1.0 §8.4; [ADR-004](./004-wallet-agnostic-federation.md)) is a
request-bound option behind `WALLET_FEDERATION_ENABLED`, not in the first
slice. The WebAuthn provider this needs has shipped with ADR-017
(`libs/server/federation/src/providers/webauthn.provider.ts`). _Amended 2026-10-09
(maintainer, ADR-017 question 10):_ it is one WebAuthn provider, shared by
this record and ADR-017.

## Alternatives considered

| Alternative                                                                                    | Why not                                                                                                                                                                                                                                                                                                                      |
| ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Adopt draft-liu's `delegation_chain` in the token now                                          | Individual `-00`, June 2026; records of 500–1000 bytes per hop; `wit://` identifiers defined only in its own terminology; signed-field set still moving. Ledger plus `qauth_delegation` carries the same facts; revisit on the §2 trigger.                                                                                   |
| draft-niyikiza offline attenuation (holder-derived child tokens, no AS)                        | No `sub`, so no on-behalf-of; no ledger, so no dashboard or cascade; not an access token at any RS. Its `par_hash` binding is borrowed as `ath` in the spawn assertion.                                                                                                                                                      |
| Transaction Tokens as the tree identifier                                                      | Per-invocation, minutes-scale, single trust domain, "MUST NOT be used as an access token" (-11 §13.13). Not a durable root.                                                                                                                                                                                                  |
| One DCR client per agent instance                                                              | Anonymous DCR clients are unowned ([ADR-012](./012-dynamic-client-ownership.md)), get `NULL` `max_agent_mode` and a secret to keep; a `client_id` names a registration, not an instance. The instance is the key.                                                                                                            |
| `may_act` as the allowed-children carrier                                                      | RFC 8693 §4.4 `may_act` is one party, a JSON object; a set of agent types is not expressible. `aud` ∋ client identifier is an example value §2.1 allows, read as "who may present this at the STS" per the splicing thread, and it is what GATE 3c already checks.                                                           |
| A ledger `aud_ceiling` in place of GATE 4b's subject-`aud` bound                               | Moves the on-token invariant `aud(c) ⊆ aud(p)` into a table; a resource server could no longer verify audience monotonicity from the tokens alone, and the consent screen would lose the resource ceiling it shows today. Enrichment keeps 4b byte-identical.                                                                |
| A refresh token per spawned node                                                               | Reverses "no refresh token for a delegated token", replaces the on-token floor `exp(c) ≤ exp(p)` with a ledger check, and inherits a seven-day default; RFC 9449 §5 says a confidential client's refresh token is not DPoP-bound, so the node's key would not even protect it. Renewal is a re-spawn.                        |
| The child's client assertion as `actor_token` (draft-ietf-oauth-actor-profile-00 §5.2.1)       | The conformant rebind shape, and a second URN relaxation on GATE 2; it names the child, not the parent's authorisation. Named as the future path, not adopted.                                                                                                                                                               |
| The spawn assertion in the `actor_token` slot                                                  | RFC 8693's `actor_token` is the acting party's own identity, and GATE 2 pins it to access tokens. A parent-signed statement about a child is a different object; a new parameter keeps the semantics honest and GATE 2 untouched.                                                                                            |
| mTLS instead of DPoP                                                                           | A certificate per process needs a CA on the box; DPoP needs a JWK. An OS-level authority manager's wire is bearer-shaped either way; the JWT stays the credential.                                                                                                                                                           |
| A local broker that mints platform credentials itself (for example GitHub installation tokens) | Puts the upstream app identity's long-lived private key and the vend policy on the developer box, same uid as the model's shell: the agent could widen its own ceiling by editing a file. The STS keeps both server-side; the broker forwards, caches and deletes.                                                           |
| Hooks as the enforcement point                                                                 | A harness's pre-tool hook (Claude Code's `PreToolUse`, for example) cannot inject or remove a credential and cannot attribute an in-process sub-agent's CLI call. Hooks stay UX.                                                                                                                                             |
| Short lifetimes only, no ledger cascade                                                        | The floor, kept. The user must be able to kill a tree from the dashboard within the window, and a refused refresh is not an audit trail.                                                                                                                                                                                     |
| Macaroons / Biscuits                                                                           | HMAC chaining gives attenuation without proof of possession; Biscuits need a Datalog engine at every RS; neither is an OAuth token at resource-guard, a git host or a database (GitHub and PostgreSQL, for example).                                                                                                         |
| The agent as a `users` row (a service account)                                                 | A user is the on-behalf-of `sub`; making the agent one would let a tree root in it with no human, which the exchange gate refuses on purpose (§1). A user also holds credentials of its own; an agent holds none (§13).                                                                                                      |
| The agent as an `oauth_clients` row                                                            | A `client_id` names a harness type shared across users and boxes (§6, §9); one client per agent recreates the per-instance registration ADR-012 rejected, and `developer_id` is NULL for every anonymous client. A client is not owned by a user the way an agent is.                                                        |
| Agent identity in `act` (`act.sub` = agent)                                                    | draft-ietf-oauth-actor-profile-00 §5.2.1 makes `act.sub` of an OAuth client its `client_id`, and §13.10 wants it durable and never key-derived; the agent is not a client, and the harness type still has to be named. The agent is a ledger column and an introspection member, not an `act` member (§13).                  |
| A public per-`jti` or per-commit resolver on QAuth                                             | Puts ledger rows behind a URL anyone can enumerate from public commits; `tree_id` and `jti` confer nothing, but the rows are the owner's (§2, §6). The profile shows the principal and nothing below it; resolving a commit is the owner's own systems' job (§9, §13).                                                       |
| Model name as a ledger fact                                                                    | QAuth never sees the model: the harness hooks report it at session start and on a switch, a loopback proxy sees it on the wire, and neither is QAuth's own observation. A report stays a report (§7, T7).                                                                                                                    |
| SSF stream management for agent-side transmitters                                              | Receiver-initiated by design (SSF 1.0 §7, §8): the receiver reads the transmitter's well-known configuration and creates the stream there, which a local daemon behind NAT cannot serve. RFC 8935 with an out-of-band `agent_transmitters` row now; a transmitter-initiated registration goes to the WG (§7).                |
| Commit signing by the broker or by QAuth                                                       | A broker-held per-node key verifies against the ledger but a git host that does not know the key shows each agent commit Unverified (for example, GitHub reports `unknown_key`); a QAuth-side signer with a registered key shows Verified but puts the AS on each commit, against the hot-path rule. Unsigned (decision 12). |
| Widen the live token or tree when the owner approves                                           | Breaks the invariant: every child spawned afterwards inherits the extra right, and the root consent no longer bounds the tree. An elevation is a separate leaf for one node (§14).                                                                                                                                           |
| An approve button in the notification (chat bot, email)                                        | The button is not bound to a passkey on QAuth's origin: anyone who can read the channel — or the agent, if it can post there — could approve. A notification carries a link only (§14).                                                                                                                                      |
| "Don't ask again" as an automatic approval                                                     | One tap becomes a standing grant for whatever the agent asks next; "approve for a while" already covers repeats of the same delta. A mute only denies (§14, decision 14).                                                                                                                                                    |
| A TOTP code as the approval factor                                                             | A one-time code can be relayed by a phishing page; a passkey is bound to QAuth's origin. Not accepted in any profile (decision 15).                                                                                                                                                                                          |

## Standards position

The composition caveat is the honest headline: **RFC 9449, RFC 9396, RFC 8707
and RFC 9700 never mention token exchange, and RFC 8693 never mentions `cnf`.**
"DPoP-bound exchange", "RAR narrowing on exchange" and "`aud` subset across
hops" are QAuth rules anchored on RFC 9449 §5's "regardless of grant type" and
RFC 9396 §6.1's "fewer permissions" — composition by analogy, not text.

_Amended 2026-12-31 (#1662):_ **QAuth follows the actor profile and does not
claim conformance to it.** QAuth takes the shape of `act` from
draft-ietf-oauth-actor-profile-00, and the rules that §2, §3 and §4 state. It
deviates in four places: `act.sub` does not name the instance, an old actor
without `iss` is copied as it is, a verifier that has never heard of DPoP gets
a bound leaf (§3), and an `actor_token` never sets the actor (§4). In 1.0 QAuth
does not advertise
`actor_profile_token_exchange`, `actor_profile_required` or the `actor-profile`
grant profile (`urn:ietf:params:oauth:grant-profile:actor-profile`).

| Piece                                                   | Position                                                              | Hook                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------------- | --------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hop grammar, `act` nesting, top-level-only policy       | Covered                                                               | RFC 8693 §2.1, §4.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Who may present a token at the STS                      | Covered by analogy; list-thread guidance                              | RFC 8693 §2.1 (client identifier as an example `audience` value), §4.4 `may_act`; the splicing thread's `aud(N) = sub(N+1)`; GATE 3c                                                                                                                                                                                                                                                                                                                                                |
| Sender constraint, `cnf.jkt`, DPoP at the RS            | Covered by composition                                                | RFC 9449 §4.2, §5 ("regardless of grant type"), §5.2, §6, §7, §7.2; RFC 9700 §2.2.1; RFC 9449 never mentions exchange                                                                                                                                                                                                                                                                                                                                                               |
| Audience narrowing per hop                              | Covered by analogy                                                    | RFC 8707 §2.2 "subset thereof" (code and refresh only), §3 multi-audience caveat; RFC 8693 §2.2.2 `invalid_target`; monotonicity across exchange is GATE 4b                                                                                                                                                                                                                                                                                                                         |
| Purpose and ceilings                                    | Covered (mechanism); QAuth-defined (type)                             | RFC 9396 §2, §2.2, §6, §7, §9.1, §9.2, §12 (sanitise; bound by the type); RFC 9728 `authorization_details_types_supported`; the `agent-task` type and its subset rule are QAuth's, and §6.1 says no comparison is standardised                                                                                                                                                                                                                                                      |
| `act.iss`, `sub_profile`, loose schema, preserve/extend | WG draft (followed; no conformance claimed)                           | draft-ietf-oauth-actor-profile-00 §3.2, §3.4 (deviates for an old actor without `iss`), §3.6, §3.6.2 (Table 4), §3.7 (deviates for a verifier that has never heard of DPoP), §5.2 rule 2, §6.5, §13.5 (deviates), §13.10                                                                                                                                                                                                                                                            |
| Presenter transition on spawn                           | QAuth-defined                                                         | This record is the companion profile of draft-ietf-oauth-actor-profile-00 §11: a spawn is a presenter rebind whose source of the new actor is the spawn assertion, not an `actor_token`, and the narrow is a continuation (§5.4, Table 7); §5.2.1 named as the future path                                                                                                                                                                                                          |
| Spawn assertion                                         | QAuth-defined                                                         | Nearest: RFC 6749 §8.2 extension parameter, RFC 7521 assertion framework, RFC 10070 `aud` rule, RFC 8725 §3.11 explicit `typ`, draft-liu §5.2 `delegatee_id`, RFC 9449 §4.2 `ath` computation                                                                                                                                                                                                                                                                                       |
| Per-hop lineage                                         | Proposed by draft (not adopted); QAuth ledger                         | draft-liu-oauth-chain-delegation-00 §4, §10.6 chain by reference                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Child bound to the exact parent token                   | Proposed by draft (idea reused)                                       | draft-niyikiza-oauth-attenuating-agent-tokens-02 §4.6 `par_hash`                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Tree identifier in access tokens                        | QAuth-defined claim; not the registered `sid`                         | `tree_id`, a private claim name (RFC 7519 §4.3); not in RFC 9068, not in the introspection registry; the IANA-registered `sid` (Front-Channel Logout 1.0 §3; Back-Channel Logout 1.0 §2.1) keeps its session meaning on ID and logout tokens (ADR-019 Decision 3), and one name cannot carry both                                                                                                                                                                                   |
| Introspection members                                   | Covered / QAuth-defined                                               | RFC 7662 §2.2; registered `act`, `cnf`, `authorization_details`, `jti`; extension `tree_id`, `token_use`, `qauth_delegation` (cross-domain use would need Specification Required registration; `delegation` is OpenID Federation 1.0 §13.6)                                                                                                                                                                                                                                         |
| Revocation cascade                                      | Covered (policy); QAuth-defined (API)                                 | RFC 7009 §2.1 "related tokens and the underlying authorization grant"; revoke-by-`tree_id`/`jti` endpoints are QAuth's                                                                                                                                                                                                                                                                                                                                                              |
| Session-revoked signal                                  | Covered                                                               | SSF 1.0 §3.3 `complex`, §3.5 `jwt_id`, §7, §8.1.1; RFC 8935 push, RFC 8936 poll; CAEP 1.0 §3.1 (Final, 29 August 2025; approval announced 2 September 2025); RFC 9493 `opaque`, `iss_sub`                                                                                                                                                                                                                                                                                           |
| Resource-side action events                             | Covered (envelope); QAuth-defined (event type)                        | RFC 8417 §2.2 (`events`, `txn`, `toe`), RFC 8935 push; the `agent-action` URI is QAuth's                                                                                                                                                                                                                                                                                                                                                                                            |
| Agent-side transmitters and their registration          | Covered (envelope); gap (registration); QAuth-defined (members)       | RFC 8935 push with out-of-band keys; SSF 1.0 §7–§8 stream management is receiver-initiated and does not fit a NAT'd transmitter; no CAEP or SSF event type describes an agent's action (CAEP 1.0 §3 defines session, token-claims, credential, assurance-level, device-compliance and risk-level changes — states, never acts); the `model` and `reason` members and the server-written `agent_id` column are QAuth's; both gaps are what QAuth takes to the Shared Signals WG (§7) |
| Agent identity record                                   | Proposed by draft (shape adopted); QAuth extension (avatar, bindings) | draft-wzdk-scim-agent-resource-00 §3, §4.1, §4.2 (`Agent` resource, `agentUserName`, `displayName`, `description`, `active`, `owners`; no email, no avatar, no binding), RFC 7643 §3.3 extension schemas; the `urn:qauth:…:extension:agent:1.0-rc.0` schema is QAuth's; draft-ietf-wimse-aims-01 §10.3 keeps `client_id` = the acting workload, which is why the agent is not in `act` (§13)                                                                                        |
| Commit provenance                                       | Product convention; kernel process document                           | git author/committer identities; the platform-assigned attribution address (example, GitHub: App bot login and `noreply` address); `Documentation/process/coding-assistants.rst` (`Assisted-by: AGENT:MODEL`, humans only add `Signed-off-by`); a git host's signature verification reasons (example, GitHub: `unknown_key`) for the signing question (decision 12)                                                                                                                 |
| Out-of-band approval                                    | Covered (decoupled flow); QAuth-defined (elevation, mute, budget)     | OpenID CIBA Core 1.0 §7.1 (one hint of three, `binding_message`, `requested_expiry`, profile parameters), §10.1 (poll), §11 (errors); RFC 9396 §3 (`authorization_details` in CIBA); FAPI-CIBA working copy §4.1.1 (poll, `binding_message`, confidential clients); AuthZEN AARP Draft 1 §7, §12; OID4VP 1.0 §8.4; WebAuthn Level 3; NIST SP 800-63B-4 §3.2.5                                                                                                                       |
| Decision API                                            | In 1.x (#1674). Covered; WG-draft binding; QAuth context              | AuthZEN 1.0 §6.1, §9.2, §10.1, §11.2 (Final, 11 January 2026); COAZ-MCP Binding §7.1, §11.2 (WG Draft 1); `context.qauth` is QAuth's; AARP noted                                                                                                                                                                                                                                                                                                                                    |
| Agent framework vocabulary                              | WG draft (Informational)                                              | draft-ietf-wimse-aims-01 §8 (LLM never holds credentials), §10.3 (`client_id` = agent, `sub` = user), §11 (audit minimums)                                                                                                                                                                                                                                                                                                                                                          |
| CLI credentials                                         | Product documentation                                                 | git-credential protocol; examples: PostgreSQL 18 `oauth` HBA and validator API (database adapter), GitHub App installation tokens, `gh` environment precedence and octo-sts (`github` adapter)                                                                                                                                                                                                                                                                                      |
| OS-level authority managers                             | Planning prose in the one worked example; no decision-log id          | The manager's own written window and ceiling rule; the example's citations are in the Example: vitrin block that closes the composition section (§10); a manager's normative entry, where owed, may amend the 300 s default                                                                                                                                                                                                                                                         |

### Watch list

A line whose `Pin row` says yes has a row in
[`docs/spec-pin-log.md`](../spec-pin-log.md) (#1661), with a `Re-check by` date
no later than its expiry. `spec-pins.test.ts` fails the build on a past date,
and on a `latest` row whose re-check comes after its expiry date. A `derived` or
`deliberate` row takes the quarterly date instead, because the document that
names its revision keeps it alive: ID-JAG is one, since the MCP EMA extension
names `-04` (pin log, 2026-10-22). A draft in the RFC Editor queue does not
expire.

Two kinds of document have no row. A published RFC does not change, so there is
nothing to re-check, and it leaves this list: draft-ietf-oauth-rfc7523bis, now
RFC 10070, did. An expired draft without a successor has no newer revision to
look for, so its line stays only to record what became of it. Any other line
without a row gives its own reason.

The dates of a draft are Datatracker's. The revision here is the newest one. The
sections above cite the revision they were written against, which can be older.

| Document                                                                    | Revision · date                               | Expires                           | Why watched                                                                                                                                                                                                     | Pin row                                                 |
| --------------------------------------------------------------------------- | --------------------------------------------- | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| draft-ietf-oauth-actor-profile (WG)                                         | `-00` · 18 Dec 2026                           | 21 Jun 2027                       | `act` shape and rules followed (§3, §4); depends on entity-profiles                                                                                                                                             | yes                                                     |
| draft-mcguinness-oauth-actor-profile (individual)                           | `-02` · 26 Nov 2026                           | replaced 18 Dec 2026              | the revisions before adoption. The WG document above replaced it, with the rules of its `-02`; this record cited its `-00` until #1662                                                                          | none: replaced by the line above                        |
| draft-mora-oauth-entity-profiles (individual)                               | `-02` · 16 Oct 2026                           | 19 Apr 2027                       | defines `ai_agent`, the `sub_profile` value in `act` (§3)                                                                                                                                                       | yes                                                     |
| draft-liu-oauth-chain-delegation (individual)                               | `-00` · 8 Jun 2026                            | expired 10 Dec 2026, no successor | the trigger for `delegation_chain` (§2) did not fire. draft-liu-oauth-delegation-chaining-00 (2 Nov 2026), by the same author, is another design and has no such claim                                          | none: expired, no successor                             |
| draft-niyikiza-oauth-attenuating-agent-tokens (individual)                  | `-02` · 27 Oct 2026                           | 30 Apr 2027                       | attenuation invariants                                                                                                                                                                                          | yes                                                     |
| draft-asor-wimse-agent-delegation-chain (individual)                        | `-04` · 7 Dec 2026                            | 10 Jun 2027                       | header and change logs only; open before citing                                                                                                                                                                 | yes                                                     |
| draft-ietf-wimse-aims (WG, Informational; replaces draft-klrc-aiagent-auth) | `-01` · 2 Nov 2026                            | 6 May 2027                        | audit minimums; "LLM MUST NOT hold credentials"                                                                                                                                                                 | yes                                                     |
| draft-ietf-oauth-transaction-tokens (WG)                                    | `-11` · 30 Jul 2026                           | 31 Jan 2027                       | rejected as tree id; `txn` reused                                                                                                                                                                               | yes                                                     |
| draft-ietf-oauth-identity-assertion-authz-grant (WG)                        | `-06` · 31 Oct 2026                           | 4 May 2027                        | ADR-011 pin, `derived` from the MCP EMA extension, which names `-04`; actor profile layers on it                                                                                                                | yes, `derived` at `-04`                                 |
| draft-ietf-oauth-client-id-metadata-document (WG)                           | `-03` · 2 Nov 2026                            | 6 May 2027                        | agent client naming                                                                                                                                                                                             | yes, `deliberate`: `-00` cited, as MCP does             |
| draft-ietf-wimse-workload-creds (WG; s2s-protocol is dead)                  | `-03` · 30 Oct 2026                           | 3 May 2027                        | one identity per credential                                                                                                                                                                                     | yes                                                     |
| draft-ietf-wimse-wpt (WG; s2s-protocol is dead)                             | `-02` · 27 Aug 2026                           | 28 Feb 2027                       | the proof that goes with a workload credential                                                                                                                                                                  | yes                                                     |
| draft-oauth-ai-agents-on-behalf-of-user (individual)                        | `-02` · 26 Aug 2025                           | expired 27 Feb 2026, no successor | expired; its consent-time disclosure of the acting party is the precedent for §11's allowlist line; `requested_actor` itself not adopted                                                                        | none: expired, no successor                             |
| AuthZEN COAZ Framework, COAZ-MCP Binding and AARP (OIDF WG drafts)          | working copies · 2 Dec, 16 Dec and 2 Oct 2026 | —                                 | request shape; park-and-approve. COAZ is split since 17 Jul 2026, into a framework and bindings: COAZ-MCP, and COAZ-RAR since December                                                                          | none: they matter only with the decision API, 1.x       |
| OpenID CIBA Core 1.0 (OIDF, Final)                                          | Final · 1 Sep 2021                            | —                                 | the backchannel request remote approval is built on (§14)                                                                                                                                                       | yes                                                     |
| FAPI-CIBA (OIDF, Implementer's Draft)                                       | working copy · 26 Jun 2026                    | —                                 | §14 follows its choices: poll, `binding_message`, confidential clients                                                                                                                                          | yes                                                     |
| MCP Authorization                                                           | 2026-07-28                                    | —                                 | its `ext-auth` EMA extension fixes the ID-JAG revision                                                                                                                                                          | yes                                                     |
| draft-wzdk-scim-agent-resource (individual, Informational)                  | `-00` · 5 Jun 2026                            | expired 7 Dec 2026, no successor  | `Agent` resource shape adopted (§13). The SCIM WG was consolidating it with draft-abbey-scim-agent-extension (IETF 125 slides), which has expired too. The SCIM projection is in 1.x: look for a successor then | none: expired, no successor                             |
| draft-kushwaha-scim-agent-governance (individual)                           | `-00` · 27 Jul 2026                           | 28 Jan 2027                       | lifecycle and autonomy extension on the same resource; not adopted, watched for the avatar/binding question                                                                                                     | none: it matters only with the SCIM projection, 1.x     |
| OpenID Shared Signals Framework 1.0, CAEP 1.0 (OIDF, Final)                 | Final · 29 Aug 2025                           | —                                 | the streams and events of §6 and §7                                                                                                                                                                             | yes, one each                                           |
| Shared Signals WG agentic extension (OIDF)                                  | announced Jul 2026, no draft yet              | —                                 | where the `agent-action` event type and a transmitter-initiated registration would be proposed (§7)                                                                                                             | none: no document to pin                                |
| Linux `Documentation/process/coding-assistants.rst`                         | 14 Oct 2026                                   | —                                 | §9 reused its `Assisted-by` semantics. The kernel removed that tag on 14 Oct 2026, and the file still says that an agent must not add `Signed-off-by`. #1674 changes §9                                         | none: a process page, not a specification QAuth follows |

## Explicitly out of scope

Machine-to-machine trees with no human root: exchange refuses a
`client_credentials` subject, and this record keeps it so. Cross-domain trees.
In 1.0, with `AUTHORITY_TREE_ENABLED` on, an agent type cannot mint an
ID-JAG: GATE 2 refuses the request
(decided 2026-10-09, ADR-015 question 3). Any other ID-JAG or
identity-chaining hop ends the tree at the domain boundary, and
the ID-JAG mint path of ADR-011 stays outside it — an assertion minted from a
tree token carries no `act` and no `tree_id`, the ledger records the mint as a
`kind: id-jag` row that can have no children, and the foreign AS's tokens are
outside the tree. A restore-token
analogue or any durable rung at an OS-level authority manager: a later ADR
after that manager's own design for durable rungs settles (the example's
planning item is in the Example: vitrin block, §10), if ever. A
policy language for the PDP: AuthZEN carries the question, not the policy.
Attestation of the process that holds a key:
draft-ietf-oauth-attestation-based-client-auth is not evaluated here.

**The agent's own systems.** Everything an agent principal (§13) does with
its identity outside QAuth is the owner's domain, not this record's. It is
the owner's own systems, out of QAuth's scope and not specified here:
provisioning the platform side of a binding (creating the upstream app identity on the
platform, such as a GitHub App; uploading its logo; setting an avatar on
another platform); the
runtime, memory and planning layers that produce a `reason`; the proxy or
harness that reports a `model`; the index that resolves a commit hash to a
node (QAuth stores the pushed hashes the broker's `git-push` SET carries, §9,
and serves them to the owner — it builds no resolver, §13); the wording of a
commit message beyond the lines the broker writes or refuses (§9); commit
signing (decision 12); and any public claim made in the agent's name that
QAuth did not itself record. QAuth's rule for all of it is T7: a claim stays
a claim, the ledger row is the fact, and nothing QAuth serves blurs the two.

## Phasing

Each phase is one or two mergeable PRs with named tests; no phase loosens a
gate.

- **P0 — the root is observable, and answers "which agent, in which session,
  with which scopes, opened this PR".** **0a, server:** the
  `AUTHORITY_TREE_ENABLED` switch as the Decision defines it; `tree_id` on agent
  tokens (code, refresh, exchange) and the `refresh_tokens.tree_id` column;
  `agent_token_ledger` and
  its repository; ledger writes at the three mint sites; the rule for a
  subject with no `tree_id` and the NULL-`tree_id` refresh rule;
  introspection members `jti`, `tree_id`,
  `token_use`, `act`, `qauth_delegation`; `GET /api/agent-sessions` and
  `/{tree_id}`; the
  STS with its first adapter, `github`, on an operator-set per-type policy,
  the type's `registered_rights` (§5); the agent type's grant rule (§1);
  spec-pin rows with their
  `Re-check by` dates. In P0 the STS accepts the node's bearer token (no proof
  until P1a); the broker's root `aud` is the seeded `audience` allowlist —
  own `client_id`, child types, the STS resource — since the broker sends no
  `resource`; a PR opened through a platform's own MCP server (for example, a
  GitHub MCP server) is outside this answer
  until P3. Tests: with the flag off, every token and the exchange are
  byte-identical to today's and no ledger row exists; claim presence and
  inheritance across code → refresh → exchange; one ledger row per
  `tree_id`-carrying mint and none for `client_credentials`, and a failed write
  fails the mint; a subject with no `tree_id` starts a new tree with a
  `kind: root` row; a refresh family with a NULL `tree_id` gets none at its
  next refresh,
  including one whose CIMD client starts declaring `is_agent` after consent;
  the introspection schema; with the switch on, an agent type's ID-JAG
  request fails `invalid_request` at GATE 2; the seed manifest refuses an
  agent type registered with any method but `private_key_jwt`, or with any
  grant a tree does not use (§1), and the token endpoint refuses each to
  one; the STS refuses a resource outside policy, against a
  mock upstream (for `github`, a repository, against a mock GitHub), a token
  with no ledger row, an empty `actions` set and a vend whose platform read
  fails.
  **0b, broker:** _Amended 2026-12-31 (#1674):_ the two tests of §9's loopback
  listener are in v0.6: a peer of another uid refused there, and a request whose
  secret names a node above or beside its caller's. The socket's half of the
  first test stays, and so does the port of `login`, which is another listener
  (§1). `login` on an ephemeral loopback port with
  PKCE, git-credential `get`, the platform-CLI shim (`gh`, for the first
  adapter), the commit trailer, the log. Tests: vend within policy, refusal
  logged, a `setsid`/double-forked descendant of a read-only node is refused,
  not attributed to the session; a process that reuses an exited teammate's
  pid is refused; vended credential deleted at node end (for `github`, the
  installation token); a trailer resolves
  to a ledger row; a teammate registration naming a lead its caller does not
  descend from, with no handle, is refused, one presenting the lead's handle
  binds under the lead, and a second use of that handle is refused; a
  session registration from under a bound node starts no root; a resumed
  session binds under its root only after the person approves the root's
  screen again; on a host with one root per broker start, a registration
  from outside the broker's process starts a root of its own through its
  screen; a call on a connection whose peer has exited is refused,
  whatever process now has its pid; a peer of
  another uid is refused at the socket and at the loopback listener, and a
  loopback request whose secret names a node above or beside its caller's is
  refused; a child under another uid
  reaches the broker only through its spawner's connection. **0c, agent
  identity:** the `agents` and `agent_bindings`
  tables, `agent_id` on the authorization request, on `refresh_tokens` and on
  the ledger's root row (§1, §2), the owner check at authorization,
  `qauth_delegation.agent`, the consent line (§11), the public profile, and
  the broker's author identity and `Agent:`/`Model:` lines from the binding
  (§9); revocation by agent waits for the §6 walk in P2. Tests: a grant
  naming an agent the `sub` does not own fails `invalid_request`; a grant
  naming an inactive agent fails the same way; a grant naming none is
  byte-identical to today's; every descendant row carries the root's
  `agent_id`; the profile of a private agent is 404 and the profile of a
  public one carries no `tree_id`, `jti` or scope; a commit made through the
  broker under an agent root is authored by the binding's login and address;
  a node-supplied `Signed-off-by` is refused; a binding whose `adapter_ref`
  is assigned to another owner, or to none, fails, and so does a second
  binding with the same `adapter_ref` or `external_id`; the STS refuses a
  vend from the binding of an agent other than the token's, and one from a
  binding whose `adapter_ref` is no longer assigned to the agent's owner
  after a reassignment or a transfer. Honest limits:
  the spawn proof
  is possession-only until P1; the MCP leg is still the harness's own
  non-agent DCR/CIMD client (Claude Code's, in the example adapter), which
  never sends `is_agent`, so it is outside
  the tree until P3 (harness adapter contract, example adapter, row 8);
  same-type children are told
  apart by ledger rows only; and the platform side of a binding is
  provisioned by the owner, outside this record.
- **P1 — keys and the tree.** **1a:** DPoP at the token endpoint (`cnf.jkt`,
  `token_type`, nonce) through the shared verifier behind `DPOP_ENABLED`
  (§3), `dpop_bound_access_tokens` in the seed manifest,
  `AGENT_BEARER_LEAF_RESOURCES`, key custody in the broker, the
  introspection member `cnf`; `private_key_jwt` at introspection and
  revocation moved to ADR-017's F0 (§2). **1b:**
  `spawn_assertion` and GATE 3d,
  GATE 4d, narrow versus spawn and node identity, the `act` shape and loose
  schema, `spawn_allowlist` and `aud` enrichment with the 3d allowlist check,
  `spawn_receipt`, the renewal sweep. Tests: a proof under the wrong key
  fails; a `cnf` subject exchanged to a new key without an assertion fails
  `invalid_request`; a replayed assertion fails; a root grant carrying
  `agent:exec agent:readonly write:foo read:foo` spawns a read-only child and
  the child's exchange for `write:foo` fails `invalid_scope` at 4a, and at 4d
  when its type is registered without it; a `reviewer` seeded without an
  allowlist cannot spawn a `reviewer` even when its `aud` names it;
  a root type spawning its own type fails when its allowlist omits itself
  (the example seed's `lead`, decision 7);
  a same-key narrow leaves `act` byte-identical and depth unchanged; a child
  of another type adds one actor to `act`, and a child of the same type adds
  none; a leaf cannot spawn.
- **P2 — purpose, ceiling, revocation.** The `agent-task` RAR type end to end
  with server-written `caused_by` and the introspection member
  `authorization_details`; the consent ceiling; revocation by `tree_id`
  and `jti`, the identifier API, the cascade and ancestry ownership; the
  `agentAccessTokenLifespan` row; the `tree_id` and `jti` revocation signals on
  the shipped transmitter (§6); the STS narrowed by
  `authorization_details`; `POST /api/agents/{id}/revoke` with its
  owner-or-admin rule (§13); `POST /api/agent-sessions/revoke-all`, with
  sign-out leaving refresh families that carry a `tree_id`, except a CIMD
  client's that no longer declares `is_agent` (decision 1); GATE 4d's rights
  half and the root's rights bound at `/authorize` (§5). Tests:
  widened `locations` fails
  `invalid_authorization_details`; a child whose type's `registered_rights`
  lack a write action fails `invalid_authorization_details` at 4d although
  its parent grants it; a root beyond its type's `registered_rights` or its
  agent's root ceiling fails at `/authorize` and never reaches the screen;
  a client-supplied `caused_by` is rejected;
  revoke-by-agent makes every tree rooted in the agent inactive and leaves
  the owner's other agents' trees alone, and a node calling it is refused;
  revoke-by-`tree_id` makes every descendant inactive at introspection and in the
  denylist; a spawn or renewal whose parent row is revoked fails
  `invalid_request`; a denylist write failure mid-cascade answers 503 and leaves
  every marked row inactive at introspection; revoke-by-`jti` leaves siblings
  active; a revoked node is not renewed by the next sweep (the re-spawn for
  its key fails `invalid_request`); a denylisted or `revoked_at` subject token
  cannot spawn; revoking the root's `jti` refuses the next refresh; sign-out
  ends the refresh family of a CIMD client that no longer declares
  `is_agent` and leaves a `tree_id`-carrying agent family; after revoke-all, a
  subject token with no `tree_id` issued before it fails `invalid_request`; the
  consent screen shows the union of modes, the allowlist, every `locations`
  and `actions` entry escaped, the `aud` resources, the refresh family's
  expiry, the depth cap and the binding code.
- **P3 — observation.** _Amended 2026-12-31 (#1674):_ these items are not in
  v0.5, and their tests move with them. In 1.x: `GET /scim/v2/Agents`. In v0.6:
  the `agent_transmitters` row, the one-hop subject rule and `source: agent`;
  the portal's live tree; the header-hook leaves. In v0.5 QAuth stores events of
  resources and brokers only, the owner's page reads the tree and is refreshed,
  and an MCP server's calls join the tree through the `stdio` proxy only.
  The RFC 8935 push endpoint and event type, the
  `agent_actions` table, the operator-set `event_audiences` column on
  `oauth_clients` and `AGENT_EVENT_WINDOW`; resource-guard normalises
  `act`/`tree_id`/`jti`, verifies DPoP per resource, emits events; the
  broker's proxy and header-hook leaves (Claude Code's `headersHelper`, in
  the example adapter) so the MCP leg joins the broker's
  root and gains its `tree_id`; the portal's live tree; the `agent_transmitters`
  row and the one-hop subject rule for agent-side SETs, the `model` and
  `reason` members and the server-written `agent_id` column, the `source`
  column with its three values shown apart, the broker's `pre-push` SET (§7,
  §9), and the SCIM `GET /scim/v2/Agents` projection (§13). Tests: an event by `jti`
  lands on the right node; a revoked `tree_id` reaches the broker by poll, and a
  refused re-spawn reaches it with polling off; either deletes its
  vended credentials; a foreign local process — another uid, or a container
  on host networking — cannot obtain a signed request or a DPoP proof from the
  proxy; resource-guard with DPoP on rejects a bound token presented as Bearer
  (RFC 9449 §7.2), with DPoP off refuses it too; an agent-side SET for a `jti`
  outside the transmitter's agent's trees is refused; a transmitter-supplied
  `agent` member is refused and the stored row carries the ledger's; `model`
  and `reason` never reach introspection or the §8 request; the SCIM
  projection returns the owner as `owners[0]` and rejects writes; a broker
  SET signed with a type key, or with any key but the subject row's
  `instance_jkt`, is refused; a by-type proxy naming a type outside its
  session type's allowlist gets no node.
- **P4 — the example database adapter, the decision API and an OS-level
  authority manager.** _Amended 2026-12-31 (#1674):_ all of P4 is in 1.x, with
  the PostgreSQL adapter and the manager's verifier. The broker and the guard
  decide on claims alone in 1.0. `qauth_pg_validator`,
  the libpq hook library and the `psql` path (the PostgreSQL example adapter);
  AuthZEN evaluation and metadata,
  default off; COAZ-MCP online mode in resource-guard; the verifier contribution to
  an OS-level authority manager once that manager schedules it (for the
  worked example, the issue named in the Example: vitrin block, §10);
  re-pin every watch-list row; `delegation_chain` if its trigger
  fired. Tests: the validator refuses a token whose `aud` is not the database
  and a role outside `actions`; the PDP can deny but never widen.
- **P5 — remote approval (after P2).** The approval page uses the shipped
  WebAuthn provider (§14). P5 adds the portal setting that raises an agent's
  root ceiling with a passkey (§13, decision 17); the owner route that uploads an upstream identity's
  key (§13);
  the CIBA backchannel endpoint in poll mode, with `login_hint_token` = the
  requesting node's token; `REMOTE_APPROVAL_ENABLED`,
  `REMOTE_APPROVAL_EXPIRY` and `REMOTE_APPROVAL_BUDGET`; the `agent:request`
  scope; the `agent_approvals` table; the `kind: elevation` ledger row with
  its `approval_receipt`; the approval page; web push and the
  owner-registered webhook; mutes. Tests: an elevation carries exactly the
  approved delta and one audience; a `kind: elevation` subject cannot spawn
  or narrow; a request without `agent:request`, or over budget, is refused
  and notifies no one; a muted `tree_id` is refused and notifies no one; a
  request for a scope outside the type's registered scopes, or for rights
  outside its `registered_rights`, is refused and notifies no one (GATE 4d
  is final); a request whose `login_hint_token` has no ledger row is
  refused; a renewal matched to an open window
  resolves with no notification and no passkey, writes a new
  `kind: elevation` row under the same approval and leaves the budget
  untouched; a renewal before the live leaf's last 60 seconds fails
  `invalid_request` and notifies no one; a muted `tree_id`'s renewal is
  refused; an
  approval without a fresh passkey assertion bound to the request is
  refused; the page's headline is the typed delta and `purpose` renders
  only in the attributed box; revoke-by-`tree_id` ends an open window; a window
  never outlives the refresh family; a notification body carries only the
  request id, the agent's handle and the URL; raising a root ceiling without
  a passkey assertion is refused, and a live tree keeps its ceiling; an
  uploaded key whose platform answer names no identity, or that opens an
  identity QAuth's configuration holds, is refused, and the
  stored key is never returned by any route.

## OS-level authority manager composition

This section states §10's composition rule for any OS-level authority
manager: a local component below QAuth that verifies QAuth tokens and
enforces grants, with the token as a ceiling on what may be petitioned. It
assumes that the manager's wire is bearer-shaped and DPoP-unaware, as T3 says
of the examples there. It describes no manager as shipped. Each manager's own
documents and decision log govern it. Where a manager's own normative entry
on OAuth or on the ceiling rule is owed, that entry may amend the numbers
here, the 300 s default among them. Vitrin is the one worked example; its
planning-document identifiers, issue links, paths and scope names are in the
closing block of this section, and nothing above that block depends on it.

**What QAuth promises.** A JWT under 32768 bytes; a single-audience leaf per
manager core or per MCP server fronting it, minted with RFC 8707 `resource`;
a leaf that carries `cnf.jkt` — always for a manager core, which is
single-scheme and DPoP-unaware and so is never listed in
`AGENT_BEARER_LEAF_RESOURCES`; for an MCP server fronting it unless that
server is listed, as one whose guard has DPoP off must be (§3) — stable
across refresh because the key does not rotate with the token; RFC 7662 introspection for the verifier to consult
at refresh, off the hot path; the per-resource lifetime cap (300 s by
default, §6) as the written window, with the
fail-open sentence beside it (§6); verb-level scopes only, registered by the
resource (for example `<resource>:observe` and `<resource>:actuate`), as
ceilings on what may be petitioned, never as permissions,
no scope implying another verb, and no resource-, realm-, path- or `net:`
scopes — which layer owns that narrowing is the manager's open question;
issuer-policy changes (a new `iss` check, the `jti` denylist, key
rotation) announced so a long-lived agent sees a legible failure rather than
a bare 401. QAuth is a reference implementation and validation target, never
a dependency.

**What QAuth proposes** to a manager's OIDC verifier: that the canonical
principal be **(`iss`, `client_id`, `cnf.jkt`)** — the agent instance — with
`sub` carried as the on-behalf-of human and never folded in. A manager that
canonicalises (`iss`, `sub`, `aud`), as the worked example does, would on
every QAuth agent token, where `sub` is the human, fold every agent of one
person at one core into one principal and one admission cap, which per-agent
isolation forbids. draft-ietf-wimse-aims-01 §10.3 says resource servers MUST use
`client_id` for the agent and `sub` for the user; `client_id` names the agent
type the human sees on the consent card, `cnf.jkt` keeps one principal per
process, and a refreshed token keeps all three. The verifier ignores `act`;
the chain collapses to one principal per connection. Mid-connection
re-presentation of a refreshed token is the manager's own open item.

**What QAuth must not claim.** That a manager accepts its tokens before that
manager's own verifier ships; that DPoP is verified at the manager's
handshake (the wire is bearer-shaped; sender constraint there is the
connection's principal triple, which QAuth's binding complements, not
replaces); that revoking a token kills a connection or a grant (revocation
stops future petitions, grants a human approved run to their expiry, and a
delivered file descriptor is kernel authority); that a refresh token is a
restore token or reaches a durable rung of the manager's grant ladder (QAuth
promises none, and the worked example has none by construction); that a
manager has attenuation, sub-grants, a `revoked` push or chains deeper than
one, unless that manager's own documents say it is built; that a manager
relays `invalid_token` or `insufficient_scope` to the agent (a manager may
answer every refusal with one uniform failure); that any token claim
pre-approves a petition or skips the consent card; that a token attests a
model, a prompt, an operator or an intent; or that a manager's own open
question on per-agent tokens is decided.

### Example: vitrin

Vitrin is a public open-source OS-level authority manager. It is the one
worked example of this section and not the only such manager. Everything
specific to it is in this block. The statements below were written against
its documents on 2026-09-21 and were not re-checked when the record was
restated on 2026-10-07.

- **Documents.** Cited from the vitrin documents the Related list names
  (WS-D §7, the protocol pages and the PRD). No vitrin decision-log entry
  covers OAuth, QAuth or the ceiling rule. WS-D §5 says the entry is owed
  and, in vitrin's own words, "needs the owner's clauses rather than a
  derivation", so this record cites WS-D §7.2 and §7.6 by section and expects
  that entry may amend the numbers. The Standards position points here for
  its citations: §7.2, §7.3 and §7.5 (workstream prose) and §7.6 (the one
  section headed DECIDED in `docs/plan/13-workstream-agent-integration.md`).
- **Scopes.** The verb-level scopes are `vitrin:observe` and
  `vitrin:actuate`. Which layer owns narrowing beyond the verbs is vitrin's
  open question, WS-D §7.7(1).
- **Window.** The 300 s default in §6 is vitrin's written window. A leaf for a
  vitrin core is listed with a cap of 300 s (§6), so its leaf lives 300 s in
  every environment. WS-D §7.6 says no
  document may imply that revocation is faster than the window (T5). WS-D
  §7.7(2) says QAuth authenticates a workload, not an intelligence (T6).
- **Wire.** Vitrin's `hello` handshake is bearer-shaped and DPoP-unaware (T3,
  §3). The QAuth token is one `credential_type` among its peers (§10). Its
  `while_running` grant lifetime is the model for the dead-man switch of §6.
- **Principal.** Vitrin's own pages canonicalise (`iss`, `sub`, `aud`) and
  keep one `busy` admission cap per principal. Its per-agent pillar forbids
  folding the agents of one person into one principal. The OIDC verifier is
  tracked at https://github.com/vitrin-os/vitrin-os/issues/167 (open).
  Mid-connection re-presentation for refresh is
  https://github.com/vitrin-os/vitrin-os/issues/170 (open).
- **What QAuth must not claim, specifics.** Only the static verifier exists
  (`crates/vitrin-core/src/identity.rs`). A delivered file descriptor is
  kernel authority, and revocation does not reach it
  (`docs/protocol/13-vitrin_powerbox.md`). The durable rungs
  `until_revoked` and `always` are unreachable by construction
  (`crates/vitrin-core/src/grants.rs`). Attenuation, sub-grants, a `revoked`
  push and chains deeper than one are unbuilt Growth seams
  (`docs/protocol/04-vitrin_grant.md`). Every refusal there is one uniform
  `auth_failed`. Vitrin's §6.2 is open: §7.3(1) offers per-agent tokens as the
  answer and §5 still lists it open.
- **Out of scope.** A restore-token analogue or any durable rung waits for
  vitrin's planning item E3.7 (Explicitly out of scope).

## Harness adapter contract

A **harness** is the program an agent runs inside. It owns the session, runs
tools in subprocesses, starts sub-agents and talks to MCP servers. QAuth and
the broker cannot see inside it, so each harness gets a small **adapter**
that tells the broker what only the harness knows. The contract is the same
for every harness. What a given harness can deliver decides which tree nodes
it can bind. An adapter is advice to the broker, never authority: the broker
binds by `SO_PEERCRED` and ancestry (§12), and hooks are UX (§9).

An adapter must do four things.

1. **Register the session.** When a main agent starts, send the broker the
   harness session id and the process id over the socket, from a process in
   the harness's own POSIX session (§12). The broker opens a
   pidfd on the process (§12) and runs the root grant (§1) only when the
   caller resolves to no bound node; under a bound node the registration is
   a child of that node, or joins a host's one root per broker start when
   its caller resolves to that root's node (§1, §12). Show the binding code
   the broker returns in the session (§1).
2. **Link the parent.** For a child that runs as a separate process, send its
   session id, pid and process start time from the child, or let the parent
   register it before exec (the spawner path). The broker spawns its node
   under the bound node the caller resolves to — or, for a child outside its
   parent's process tree, under the node that issued the spawn handle the
   child presents — never under a lead the request names (§4, §12). Where
   the parent starts such a child, obtain the handle on the parent's side
   and pass it to the child's start.
3. **Report sub-agent start and stop.** For a sub-agent that runs inside the
   session process, send its instance identifier and type when it starts and
   when it stops. The report is advice. With reporting off, a by-type node's
   key lives until session end, and the node's dead-man switch is the session
   process's pidfd either way (§6).
4. **Optionally, supply a header hook for MCP.** _Amended 2026-12-31 (#1674):_
   In v0.6. In v0.5 an MCP server's calls join the tree through the `stdio`
   proxy only. Where the harness can run a
   command to obtain MCP headers per connection, point it at the broker, so
   the MCP leg joins the tree (P3). Without it, the MCP leg reaches the tree
   only through the broker's proxy (§9), or stays outside it.

An adapter holds no key and no credential. It names no node as an
attribution: a handle or label in a log is never a binding. It never chooses
a node's parent or type; the broker does (§12). It is never the
only thing that stops an action. A process that no adapter registered reaches
no bound node, and the broker refuses it (§12).

The consequence is a rule, not a caveat: **a child that needs a hard read-only
gate is spawned as a process under a different uid, or in a sandbox that
denies it ptrace-read of the parent, the parent's tmux socket and every
user-writable directory on the parent's `PATH` and `HOME`** (the spawner's
job — e.g. `bwrap --unshare-user` or a `DynamicUser=` unit). Such a child
reaches the broker only through the connection its spawner holds open for
it, never through the socket's path, and reads nothing under the parent's
`HOME` to bind; its node's parent and type are the spawner's node's choice,
never its own (§12). A process is
necessary for the gate on both legs and, until P3, sufficient on the CLI leg
only (the example adapter's row 8, P0b's honest limits). What a same-uid
child can still do to its parent is T2's residual; a sub-agent cannot be
gated at all (§12).

### Example adapter: Claude Code and the Agent SDK

Claude Code does duty 1 and the child's half of duty 2 from its
`SessionStart` hook, duty 3 from
`SubagentStart` and `SubagentStop`, and duty 4 from `headersHelper`. From the
Claude Code and Agent SDK documentation (fetched 2026-09-21): every
hook payload carries `session_id`; `SubagentStart`/`SubagentStop` carry
`agent_id` and `agent_type` and cannot block; `PreToolUse` can block and
rewrite input but cannot inject environment; the settings `env` block reaches
every Bash subprocess; sub-agents run in-process and share the session's MCP
connections and tokens unless their definition sets its own `mcpServers`;
teammates are separate processes with their own `session_id`; MCP tokens are
stored per server, not per session, and `headersHelper` re-runs on connect and
on 401; the Agent SDK passes `mcpServers` and headers per `query()`.

| Tree node                                     | Bindable (read 2026-09-21) | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The session's main agent                      | yes                        | The broker holds its key and tokens and a pidfd on the session process opened at `login`, when the main agent's `SessionStart` hook registers `session_id` and pid; a Bash subprocess maps to that session's root node only when its `SO_PEERCRED` parent chain reaches that pid. An orphaned descendant (`( cmd & )`, `nohup`, `setsid`, double fork — reparented to pid 1 or a subreaper) reaches no bound node and is refused; a child that must outlive its parent is started through the spawner path below, which passes a handle.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Spawner-started process                       | yes                        | The spawner is any runtime helper that starts nodes and sandboxes them: it spawns the node and registers the child's pid with the broker over the socket before exec (a pidfd passed with `SCM_RIGHTS`, so pid reuse cannot rebind it); the child's node is a spawn by the node the spawner's own call resolves to, of a type that node may spawn (§12). For a child under another uid or in a sandbox the broker returns a connected socket, which the spawner leaves open across the exec and which is the child's only way to the broker (§12). A label in the child's environment is for logs, never a binding; it is not the single-use environment handle of §12, which only the broker issues. The broker binds by `SO_PEERCRED`, ancestry, the connection or such a handle, and refuses a label whose node is not on the caller's ancestry. Full CLI and MCP attribution.                                                                                                                                                                       |
| Teammate                                      | yes, by ancestry or handle | A separate process; its `SessionStart` hook registers `session_id`, pid and process start time with the broker, which opens a pidfd on it (fallback pid + start time). A teammate that descends from the lead's process is spawned under the lead's node by ancestry. One that does not (for example, in its own terminal pane) presents a spawn handle that the adapter obtained under the lead and passed to the teammate's start (§12); where the harness gives the lead no way to pass one, that teammate is refused. The team config under `~/.claude/teams/` names the lead for display only and is never read as authority. The ancestry check maps every call that reaches the broker from that process, or from a descendant whose chain reaches it, to the teammate node — the CLI leg from P0b, the MCP leg once its `headersHelper` reaches the broker (P3); until then its MCP calls carry Claude Code's per-server token, the same one the lead presents (row 8). The binding ends when the pidfd signals exit, not when a pid is reused. |
| Agent SDK agent                               | yes                        | The application is the runtime: it obtains leaf tokens from the broker per `query()` and passes them in `mcpServers` headers; one process per agent is the application's choice.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Sub-agent with its own inline `mcpServers`    | by type                    | The inline server is a `stdio` entry running the broker's proxy with the agent type as an argument; the broker attributes the child by `SO_PEERCRED` and ancestry, and `SubagentStart` says which instance of that type is live. The node is a spawn by the session node, so its type must be in the session type's `spawn_allowlist`; the argument picks among those types and adds none (§12). Two concurrent sub-agents of one type share a node. Its key is created on the first `SubagentStart` of that type in the session — or, when no hook has announced the type (hooks disabled), on the proxy's first call under it — and retired on the last `SubagentStop` of that type or at session end; the start and stop events reach the broker by hooks (advice, not authority), so with hooks off the key lives until session end, and the node's dead-man switch is the session process's pidfd either way. MCP only.                                                                                                                            |
| Sub-agent sharing the session's connections   | no                         | Same connection, same token: the session node.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Any in-process sub-agent's CLI call           | no                         | The Bash tool runs in the session process; `SO_PEERCRED` sees the session; the credential vended is the session node's. `PreToolUse` can refuse as advice; it cannot make it a different principal.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Claude Code's own per-server OAuth (DCR/CIMD) | outside the tree           | A non-agent client under §1: no `tree_id`, no ledger row, no node. It joins the broker's root only when the server is reached through the proxy or `headersHelper` → broker (P3). An operator who seeds it as an agent client and points Claude Code at those pre-configured credentials gets a `tree_id` and ledger rows — but a root of its own.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |

## Consequences

### Positive

- Provable: every property is one check at mint and holds from the token
  alone (the invariant paragraph), so a read-only child is read-only by
  credential before any judgement (T6, §4) and a resource server needs only
  the token.
- Observable: a node per process, a row per hop, a receipt per spawn, an
  event per action (§§2, 4, 7); "which agent opened this PR" is answered in
  P0 from the trailer and the two `jti`-keyed logs (§9).
- Revocable: one identifier cuts a whole tree within a written window, by the
  user or any live ancestor node, not only the agent (§6).
- The CLI leg gets the MCP leg's discipline with no new token format; the
  upstream app identity's key never leaves the server and the type key on the
  box is one box's (§9).
- Attributable: a tree can root in a principal a person owns, so "whose
  agent" has one answer across sessions, platforms and time; the public
  profile states it, the consent screen names it, and a commit the agent
  wrote is authored by it rather than by a shared harness name or the
  person's own address (§9, §11, §13).
- Separable: what QAuth verified and what an agent reported about itself
  are stored, shown and served apart, so a model name or a reason can be
  logged without ever being mistaken for QAuth's word (T7, §7).
- Reachable: the owner can lift a ceiling for one step from a phone, with a
  passkey, without a shell or SSH, and without widening the tree (§14).

### Negative

- `/oauth/token` gains DPoP proof validation, two exchange gates and a ledger
  write, and introspection and revocation gain a ledger walk: the most
  branch-heavy route grows again, and with the flag on a ledger outage stops
  every agent mint (§2).
- A local daemon joins the trusted computing base on every agent host, and
  QAuth grows an STS that holds the upstream app identities' private keys (a
  GitHub App's, for the `github` adapter); the on-box type key and root
  refresh token, and the soft same-uid isolation, are T2's residuals, and a
  hard child gate costs a uid or a sandbox per node (harness adapter
  contract). A child outside its parent's process tree binds only with a
  handle its parent passes: a harness that cannot pass one leaves such a
  child refused, and a handle passed in the environment is readable by a
  same-uid process until it is used (§12).
- Revocation is fail-open for one lifetime (T5, §6); at 300 s that is one
  root-down re-spawn per node every five minutes (§4), and a vended
  credential's upstream lifetime (an hour, for `github`) shortens only by the
  broker's deletion (§9).
- One browser login per new session whenever the root names a dangerous
  scope, which every root of an `exec` type does (decision 7's example is
  one); resume reuses the root only when the dead-man walk did not reach
  QAuth, and then only through the root's consent screen again; a second
  process does not (§1, §11).
- Every new root shows the consent screen, even when a stored consent
  covers it, and `prompt=none` cannot start one (§11).
- Two of the shapes followed are individual drafts (Watch list). The SCIM
  `Agent` resource expired without a successor, and the other may do the same.
  The `act` object follows a working-group draft at its first revision, so it
  may still need a second migration.
- The MCP leg is outside the tree until P3 (Phasing; harness adapter contract,
  example adapter, row 8).
- A public profile is a new unauthenticated surface on the realm, and an
  owner-registered transmitter is a new party whose SETs QAuth stores; both
  are bounded (the profile shows the principal and nothing below it, the
  transmitter reaches one agent's trees and its rows are marked as reports),
  but each is one more thing to enumerate and one more `jwks` to rotate
  (§7, §13).
- Every provenance line outside QAuth is forgeable, by anyone and by the
  agent itself; the record can only make its own store honest about the
  difference (T7). Commit signing, the one thing that would change that, is
  not done: agent commits stay unsigned until provenance must become
  evidence (decision 12).
- QAuth grows a CIBA endpoint, a WebAuthn credential provider, a
  notification path and an approvals table (§14). The owner's phone joins
  the approval path: a lost, unlocked phone with a synced passkey is a way
  in, bounded by the delta, the budget and the window — and a human who
  approves carelessly is T8's residual.

### Neutral

- Default off in every dimension: `AUTHORITY_TREE_ENABLED=false` runs none of it
  ([Decision](#decision)), and with it on, no agent client is DPoP-required,
  no `spawn_allowlist` exists and so no root token's `aud` is enriched, no
  lifetime row changes, no transmitter or push endpoint is configured, until
  an operator says so — and no agent, binding or agent-side transmitter
  exists until an owner creates one (§7, §13). No approval request is
  possible until an operator sets `REMOTE_APPROVAL_ENABLED` and an owner
  registers a passkey (§14).
- `MAX_DELEGATION_DEPTH` stays 4 and counts the actors in `act`. The "depth 4
  or greater" of draft-ietf-oauth-actor-profile-00 §3.6.1 is
  met and draft-liu's recommended 5 is not adopted. A narrowing spends no
  depth, so lead → teammate → process → tool with a leaf per level fits.
  _Amended 2026-12-31 (#1662):_ the ledger's `depth`, at most 4 too, counts spawns
  from the root. The root is the first actor, so those four types fill `act`
  (§4, "Two counts").
- ADR-007's maintainer decision stands (the invariant paragraph); nothing on
  the wire is proprietary to a standard client; `WalletProvider.verify()` is
  untouched and still throws.

## Decisions parked for the maintainer

Each question carries the default the record was written on; the record
proceeds on that default until the maintainer decides otherwise. As of
2026-10-09 the maintainer has decided every question below.

1. **Browser logout and authority trees.** _Decided 2026-09-30 (maintainer)._
   Should a QAuth logout revoke the user's authority trees (`tree_id`)? RFC 9700
   §4.14.2 leaves automatic refresh-token revocation on logout a MAY, and
   says nothing about the access tokens below it. The maintainer's words:
   there will be a separate method that revokes all agents; agents survive
   the browser logout. Decision: trees survive sign-out. Today
   RP-initiated logout ends the browser's session and none of its refresh
   families; only a session that no browser holds, which the app's ID token
   names, takes its families with it
   (`apps/auth-server/src/app/helpers/end-session.ts`). "Sign out everywhere"
   ends all of the user's (`endAllAccountSessions`,
   `apps/auth-server/src/app/helpers/account-sessions.ts`).
   With `AUTHORITY_TREE_ENABLED` on, neither ends a refresh family that
   carries a `tree_id`; with the flag off nothing changes. One exception was
   decided on 2026-10-09 (ADR-015 question 1). Sign-out ends a `tree_id` family
   whose CIMD client has stopped declaring `is_agent`, and so its tree. A
   CIMD client's `is_agent` follows its document at every re-resolution
   (`apps/auth-server/src/app/helpers/client-resolution.ts:134`). The
   separate method is `POST /api/agent-sessions/revoke-all` (§6). By the §6 walk, it ends every
   live tree the user rooted. It has no step-up; in his words, an emergency
   stop must not wait.
2. **`purpose` and `task` provenance.** Model-authored free text, shown and
   never a policy input, or `task` restricted to operator- or spawner-issued
   identifiers? Default: free text; `caused_by` server-written.
   _Decided 2026-10-09 (maintainer):_ `task` stays free text, a label shown
   to people and never a policy input. Version 1 of the type says so (§5).
3. **Whose identity an adapter's credential carries** (example, GitHub).
   Credentials that carry the upstream app identity (GitHub: App
   installation tokens, attributed to the App's bot) or credentials that act
   as the user (GitHub: user-to-server tokens, the user's avatar with an app
   badge)? Default: credentials that carry the app identity; the trailer
   carries the agent. _Amended 2026-09-22:_ where the tree roots in an agent
   principal, the upstream app identity is the agent's binding and its bot
   identity is the author (§9, §13), which settles this on app-identity
   credentials for that case; the user-acting option remains open only for
   trees with no agent named. _Decided 2026-10-09 (maintainer):_ adapter
   credentials carry the app identity for every tree. A user-acting token
   exists only on ADR-016's pass-through leg.
4. **Which upstream app identity the adapter mints from** (example, GitHub:
   which App and installation the STS mints from) — one app identity per
   organisation or one shared. Default: one per organisation, with
   installation ids in QAuth configuration. _Amended 2026-09-22:_ one app
   identity per agent principal where one is named (§13), its slug being the
   agent's public name on the platform (GitHub: the App's slug); the
   per-organisation default holds for trees with no agent named. For GitHub,
   installation ids stay in QAuth configuration either way.
   _Decided 2026-10-09 (maintainer):_ one upstream app identity per
   organisation, never one shared, so no key is shared. An agent's own
   identity (§13) stands where an agent is named. For that identity the
   2026-09-30 decision replaced configured installation ids: the allowlist is
   by account, and foreign installations are removed (§9, §13; ADR-016 §2).
5. **Where `qauth-broker` lives** — a TypeScript app in the Nx monorepo or a
   separate project beside an OS-level authority manager's own (a Rust
   crate, for example); the PostgreSQL validator is C either way.
   Default: `apps/qauth-broker` in the monorepo. _Decided 2026-10-09
   (maintainer):_ it lives in the QAuth monorepo. Its language is chosen
   separately. Its stable surface is its language-neutral protocol.

   _Amended 2026-12-31 (#1669):_ the broker is written in Rust. This record
   needs four things of the language (checked 2026-12-29):

   | Need                                                     | Rust                                                               | Node.js                                             |
   | -------------------------------------------------------- | ------------------------------------------------------------------ | --------------------------------------------------- |
   | A peer's pidfd and uid, and `pidfd_open` (§12)           | Safe wrappers: `rustix` 1.1.7, and `nix` 0.32.0 for `SO_PEERPIDFD` | No API; needs a native addon                        |
   | Pass a descriptor to another process, `SCM_RIGHTS` (§12) | A safe wrapper: `rustix`                                           | No API on a plain unix socket; needs a native addon |
   | Keys in memory only, wiped when the node ends (§3)       | The crypto library wipes them; no garbage-collected copies         | Copies stay in the heap until they are collected    |
   | A loopback listener on an ephemeral port (§1)            | The standard library                                               | The standard library                                |

   A TypeScript broker would need a native addon for the first two rows. That
   addon would be the part that decides who a caller is, so that part would be
   Rust or C in either case. Every call in the table has a safe wrapper, so the
   broker writes no `unsafe` code of its own, the rule that
   `libs/core/crypto-native` keeps. Its keys and signatures come from
   `qauth-core` (ADR-018 §6).

6. **Same-type teammates** as one registered type (told apart by `cnf.jkt`
   and `parent_jti`) or a distinct type per role for a separate
   `max_agent_mode` cap? Default: one type. _Decided 2026-10-09
   (maintainer):_ teammates of one role share one registered type. An
   operator may split them into separate types.
7. **First seed manifest** — agent types with `max_agent_mode`, `scopes`,
   `spawn_allowlist`, `jwks` and, for a root type, `redirect_uris`. The
   default root type is operator-defined; the entries below are an example
   manifest, not a product list. Default: an example root type named
   `claude-code` (root, `exec`, allowlist naming itself and `reviewer`, one
   `redirect_uris` entry, the portless loopback URI
   `http://127.0.0.1/callback`, §1), `reviewer` (`readonly`, no `write:*`),
   `worker` (`exec`); one `jwks` key per box, distinct `kid`.
   _Decided 2026-10-09 (maintainer):_ the example root type is renamed to the
   neutral `lead`. `claude-code` appears only as a labelled example in docs.
   `reviewer` and `worker` stay. _Amended 2026-10-10:_ each type also
   carries `registered_rights` (§5) and only the grants a tree uses (§1);
   the decision is unchanged.
8. **Root-grant cadence.** One root per main-agent process (a login per
   session, per-session attribution) or one root per broker start (one login,
   concurrent sessions share a `tree_id` and a node)? Default: per process.
   _Note 2026-09-22:_ an unattended runtime — a daemon with no
   session-registration hook (§1; for example, Claude Code's is
   `SessionStart`), restarted
   independently of the broker, started
   through the spawner path — cannot carry a per-process root, since its
   every restart would cut the `tree_id` (§6); it needs the per-broker-start
   shape. A per-host setting choosing between the two, rather than one
   answer for every host, is the likely resolution. _Decided 2026-10-09
   (maintainer):_ a per-host setting, default one root per process. A daemon
   host may choose one root per broker start (§1). _Amended 2026-10-10:_ on
   such a host the shared root's node is the broker's own process, and a
   session registration joins it only when its caller resolves to that node;
   one from a process under no node starts a root of its own through its
   consent screen (§1, §12). The decision is unchanged.
9. **Agent handle namespace.** Realm-unique (`build-bot` is one agent per
   realm) or user-scoped (`alice/build-bot`, so two owners may share a
   handle)? The SCIM draft wants `agentUserName` unique across the
   provisioning domain, which is the realm. Default: realm-unique, first
   come; the profile URL is `/agents/{handle}`. _Decided 2026-10-09
   (maintainer):_ unique within the realm.
10. **Ownership transfer.** _Amended 2026-12-31 (#1674):_ In v0.6. In v0.5 an
    agent keeps its owner. _Decided 2026-09-30 (maintainer)._ May an owner
    hand an agent to another user, and does the agent's history (ledger
    rows, bindings, events) move with it? The maintainer's words: activity
    before the transfer was done under the previous owner; that history is
    not rewritten or removed; from the transfer it continues under the new
    owner's name. Decision: the current owner may transfer through the
    portal. Every ledger row keeps the `user_id` of its time, and every
    `agent_actions` row keeps it through its subject's ledger row. History
    renders from those rows; nothing is rewritten. The transfer revokes the
    agent's live trees by the §6 walk, which follows from his words: a live
    tree runs under the old owner's consent. So from the transfer the agent
    acts only under trees the new owner roots. The old owner's name leaves
    only the public profile.
11. **Agent-side transmitter trust.** _Amended 2026-12-31 (#1674):_ In v0.6,
    with the agent-side transmitters (§7). v0.5 stores events of resources and
    brokers only. Does an owner-registered transmitter
    (§7) need the realm admin's approval before its SETs are stored, or is
    the owner's registration enough? Default: the owner's registration is
    enough, because the rows it produces are already marked as reports and
    reach only that agent's trees; an admin may disable a transmitter.
    _Decided 2026-10-09 (maintainer):_ the owner's registration is enough. A
    realm admin may disable a transmitter, through the permission catalog of
    ADR-019 (ADR-015 question 10).
12. **Commit signing.** Leave agent commits unsigned (pointer only), sign
    with the broker's per-node key (verifiable against the ledger, shown
    Unverified by a git host that does not know the key; for example, GitHub
    reports `unknown_key`), or sign server-side with a key
    registered to a machine user (shown Verified, the AS on every commit)?
    Default: unsigned; the trigger to reopen is a requirement that
    provenance be evidence rather than a pointer. _Still parked 2026-09-30._
    The maintainer asked whether signing is meant to stop a malicious force
    push under the agent's identity. Branch protection and rulesets prevent
    that; the ledger detects it after the fact (§9); a signature lets a third
    party verify authorship offline. _Decided 2026-10-09 (maintainer):_
    agent commits stay unsigned. The question reopens if provenance must
    become evidence (ADR-016 §6).
13. **`model` on the ledger row?** Keep the reported model only in
    `agent_actions` (§7), or copy the first report onto the ledger's root
    row for the dashboard's convenience? Default: `agent_actions` only; the
    ledger holds what QAuth verified and nothing it did not. _Decided
    2026-10-09 (maintainer):_ the reported model stays only in
    `agent_actions`.
14. **"Don't ask again": a mute or an allow?** The owner's framing
    (2026-09-23): approval fatigue is prevented by "don't ask again for this
    session" and "don't ask for a while", and asking has its own permission
    scope, which cannot be extended. _Decided 2026-09-30 (maintainer), five
    of six answers._ The maintainer's words: it can work both ways — always
    allow, allow for a while, allow for this session, always block, mute and
    block for a while, mute and block for this session. Decision: "allow for
    a while" and "allow for this session" are the approval windows (§14,
    step 4). The two mutes stay as written. "Always block" is a standing deny
    the owner sets; it lasts across sessions and is removed in the portal
    (§14, step 4). "Always allow" is not decided: it conflicts with §14's
    rule that an approval never reaches a durable rung, so it was parked as
    decision 17, which the maintainer decided on 2026-10-06.
15. **Which factors may approve?** A passkey only, or also a TOTP or other
    offline code, or a wallet presentation bound by `transaction_data`?
    _Decided 2026-09-30 (maintainer)._ The maintainer's words: passkey
    first, the wallet later; TOTP is dangerous, because agents can fill forms
    where vitrin is not used. Decision: a passkey only, in every profile,
    `development` included; a wallet presentation later, behind
    `WALLET_FEDERATION_ENABLED`, as a request-bound option (§14); no TOTP.
16. **Where a request reaches the owner.** Web push to the portal, email, an
    owner-registered webhook, or all three — and what happens while the
    owner does not want to be reached? Default: web push, plus an optional
    owner-registered webhook that receives only the request id, the agent's
    handle and the approval URL; no email. A request nobody answers expires
    at `requested_expiry` and counts as denied; quiet hours are the owner's
    channel's business, not QAuth's (§14). _Decided 2026-10-09
    (maintainer):_ web push plus an optional webhook that carries only the
    request id, the handle and the URL. No email. An unanswered request
    expires as denied.
17. **"Always allow".** The maintainer named it among the lasting answers
    (decision 14). As an approval it would be a standing grant, which breaks
    §14's rule that an approval never reaches a durable rung. Default: not
    offered. The alternative: the owner raises the agent's default root
    ceiling in the portal, and the next root takes it through consent (§11).
    _Decided 2026-10-06 (maintainer): the alternative._ An approval prompt
    has no "always allow". The owner raises the agent's default root ceiling
    in the portal, proving it is the owner with a passkey. The body carries
    it since 2026-10-09: the `root_ceiling` field (§13), the consent screen
    (§11), §14's step 4 and P5.

## Related

- [ADR-006](./006-oauth-grants-and-audience.md) — the `aud` and
  `oauth_clients.audience` decision the root-token enrichment sits beside;
  [ADR-007](./007-mcp-first-positioning.md) — the agent-native layer this
  record extends, the independent-scope-modes decision, epic #181 and issues
  #184 and #186 as named in the code;
  [ADR-008](./008-environment-aware-authorization.md) —
  the profile resolver the lifetime row joins;
  [ADR-011](./011-enterprise-managed-authorization.md) — the exchange gate
  discipline, gate 15, `private_key_jwt`, the operator-config trust posture;
  [ADR-012](./012-dynamic-client-ownership.md) — why per-instance DCR clients
  were rejected, and the ownership check §13 reuses;
  [ADR-013](./013-same-device-return-leg.md) — the
  burn-then-bind idiom the spawn assertion's single-use `jti` follows;
  [ADR-002](./002-identifier-abstraction.md) — email as credential, not
  identity, which is why an agent has neither (§13);
  [ADR-015](./015-agent-tree-hardening.md) — the tree's fail-closed rules
  and the questions the 2026-09-30 amendment left out;
  [ADR-016](./016-agent-platform-bindings.md) — the platform side of an agent's
  identity: a public platform identity, approval-only resources, the
  pass-through leg and `handle@issuer`
- [Agent Authorization guide](https://docs.qauth.dev/integrate/agent-authorization/) —
  the shipped agent layer this record builds on;
  [`docs/spec-pin-log.md`](../spec-pin-log.md) — where the
  [watch list](#watch-list) is pinned
- Example, vitrin (an OS-level authority manager; §10): `docs/plan/13-workstream-agent-integration.md` (WS-D §7),
  `docs/protocol/01-vitrin_handshake.md`, `docs/protocol/02-vitrin_principal.md`,
  `docs/protocol/04-vitrin_grant.md`, `docs/protocol/13-vitrin_powerbox.md`,
  `docs/protocol/19-vitrin_egress.md`, `docs/PRD.md`;
  https://github.com/vitrin-os/vitrin-os/issues/167 ·
  https://github.com/vitrin-os/vitrin-os/issues/170
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) · [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) · [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) · [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) · [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) · [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) · [RFC 8417](https://www.rfc-editor.org/rfc/rfc8417.html) · [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935.html) · [RFC 8936](https://www.rfc-editor.org/rfc/rfc8936.html) · [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493.html) · [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521.html) · [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) · [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html) · [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html) · [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html) · [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) · [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) · [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) · [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OpenID Federation 1.0 §13.6](https://openid.net/specs/openid-federation-1_0.html) · [OIDC Back-Channel Logout 1.0 §2.1](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [draft-ietf-oauth-actor-profile-00](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-actor-profile-00) · [draft-mora-oauth-entity-profiles](https://datatracker.ietf.org/doc/draft-mora-oauth-entity-profiles/) · [draft-liu-oauth-chain-delegation-00](https://datatracker.ietf.org/doc/html/draft-liu-oauth-chain-delegation-00) · [draft-niyikiza-oauth-attenuating-agent-tokens-02](https://datatracker.ietf.org/doc/html/draft-niyikiza-oauth-attenuating-agent-tokens-02) · [draft-ietf-wimse-aims-01](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01) · [draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens-11) · [draft-oauth-ai-agents-on-behalf-of-user-02](https://datatracker.ietf.org/doc/html/draft-oauth-ai-agents-on-behalf-of-user-02) · [draft-asor-wimse-agent-delegation-chain-01](https://datatracker.ietf.org/doc/html/draft-asor-wimse-agent-delegation-chain-01) · [draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) · [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) · [draft-ietf-wimse-workload-creds](https://datatracker.ietf.org/doc/draft-ietf-wimse-workload-creds/) · [draft-ietf-wimse-wpt](https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/) · [draft-klrc-aiagent-auth](https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/) · [draft-ietf-oauth-attestation-based-client-auth](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/)
- [OAuth WG thread: Delegation Chain Splicing in RFC 8693 Token Exchange](https://mailarchive.ietf.org/arch/msg/oauth/6MHkSfhGfugVmcb2p08ocM7piqQ/)
- [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) · [COAZ-MCP Binding 1.0 (WG draft)](https://openid.github.io/authzen/authzen-coaz-mcp-binding-1_0.html) · [Access Request and Approval Profile 1.0 (WG draft)](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) · [Shared Signals Framework 1.0](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) · [CAEP 1.0](https://openid.net/specs/openid-caep-1_0-final.html) · [OIDC Front-Channel Logout 1.0 §3 (`sid`)](https://openid.net/specs/openid-connect-frontchannel-1_0.html) · [IANA JWT Claims registry](https://www.iana.org/assignments/jwt/jwt.xhtml)
- [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) · [gitcredentials](https://git-scm.com/docs/gitcredentials) · Example database adapter, PostgreSQL: [PostgreSQL 18 OAuth authentication](https://www.postgresql.org/docs/18/auth-oauth.html) · Example credential adapter, GitHub: [GitHub App installation access tokens](https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#create-an-installation-access-token-for-an-app) · [octo-sts](https://github.com/octo-sts/app)
- Example harness adapter, Claude Code: [Claude Code hooks](https://code.claude.com/docs/en/hooks.md) · [sub-agents](https://code.claude.com/docs/en/sub-agents.md) · [agent teams](https://code.claude.com/docs/en/agent-teams.md) · [MCP](https://code.claude.com/docs/en/mcp.md) · [Agent SDK MCP](https://code.claude.com/docs/en/agent-sdk/mcp.md)
- [draft-wzdk-scim-agent-resource-00](https://datatracker.ietf.org/doc/html/draft-wzdk-scim-agent-resource-00) · [draft-abbey-scim-agent-extension](https://datatracker.ietf.org/doc/draft-abbey-scim-agent-extension/) · [draft-kushwaha-scim-agent-governance](https://datatracker.ietf.org/doc/draft-kushwaha-scim-agent-governance/) · [SCIM WG agentic-draft progress, IETF 125](https://datatracker.ietf.org/meeting/125/materials/slides-125-scim-scim-agentic-draft-progress-00) · [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html) · [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html)
- [CAEP Interoperability Profile 1.0 (draft 01)](https://openid.net/specs/openid-caep-interoperability-profile-1_0-01.html) · [OpenID Foundation on SSF/CAEP and agentic use cases (July 2026)](https://openid.net/authzen-at-identiverse-2026-authorization-in-the-agent-era/)
- [OpenID CIBA Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) · [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) · [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) · [NIST SP 800-63B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) · Example remote owner client: [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control)
- [Linux kernel: AI Coding Assistants](https://docs.kernel.org/process/coding-assistants.html) · Example, GitHub: [GitHub App visibility](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private) · [GitHub commit signature verification reasons](https://docs.github.com/en/rest/commits/commits) · [GitHub REST: pull requests associated with a commit](https://docs.github.com/en/rest/commits/commits#list-pull-requests-associated-with-a-commit)
