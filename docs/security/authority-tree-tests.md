# Authority Tree: what holds each threat and decision

This page is for anyone who reviews the Authority Tree. It has a section for each
threat of [ADR-014](../adr/014-agent-authority-tree.md#threat-model) (T1 to T8)
and for each decision of [ADR-015](../adr/015-agent-tree-hardening.md) and
[ADR-016](../adr/016-agent-platform-bindings.md). The
[threat model](./threat-model.md#the-authority-tree) says what QAuth promises
about the tree and where its input enters. This page says what holds it.

Each numbered line says one thing that must hold, and names what holds it:

- **Test**: a test in this repository, by its file and its title. Where a title
  has `%s` or `$name` in it, the test runs once for each case of a table.
- **Issue**: the open issue that brings what is missing. A line with an issue and
  no test holds nothing yet.
- **Residual risk**: what the record accepts, as the last line of each section.

Parts of the tree are not built, and their lines name an issue alone: the broker,
which will hold the keys of agents on a developer's machine, the credential
service, action events, and remote approval. A change that builds one names its
tests here, and the security review of each part adds the lines it finds missing.

`apps/docs-checks` fails when a threat or a decision has no section, when a line
is missing or names nothing, and when a named test is not in its file or is switched
off there. It does not see a line that was removed with the others numbered anew, nor a
case that was taken out of the table of a test. It does not judge whether a test proves
its line, nor whether an issue is still open. A review does all of that.

## Threats of ADR-014

### T1: Chain splicing

- **T1.1** A token that is bound to a key gets no token under another key unless
  the holder of its key signed for exactly that token and that new key.
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "moves no token to another key without an assertion"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "refuses an assertion %s, with one event and no row"
  - Test: `apps/wire-suite/src/suites/authority-tree/spawn-assertion.wire.test.ts`, "refuses an assertion that another agent signed with its own key, and carries that key, with invalid_request (§2.2.2)"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "starts nobody by a statement for another token: that of a neighbour, or an earlier one of the same agent"
- **T1.2** A copy of the root's token is worth nothing to the agents that its
  audience names, under a key of their own or under none.
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "gives the agents its audience names nothing for a copy of the root, under a key of their own or none"
- **T1.3** No actor comes in beside the statement: an actor token next to it is
  refused, and so is one that has actors of its own.
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "takes an assertion for a move to another key alone: not under the own key, not beside an actor token, not for an unbound token"
  - Test: `apps/auth-server/src/app/authority-tree-actors.integration.test.ts`, "refuses an actor token that has actors of its own, and takes none from one that has not"
- **T1.4** A key names one agent of a tree for good. It gets no token as another agent
  type, under another parent, or once that agent has ended.
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "gives it to no other type, under no other parent, and to nobody once the node is revoked or over"
  - Test: `apps/auth-server/src/app/authority-tree-ledger.integration.test.ts`, "makes one node of two exchanges at once that show the tree a new key"
- **T1.5** Residual risk: a token that is bound to no key needs no statement, and
  each agent that its audience names may exchange it. An ordinary app has such tokens,
  and so has an agent client without a `max_agent_mode` that sends no proof. An agent
  type gets none but the leaf of T3.5, which is exchanged for nothing.

### T2: Key exfiltration via environment

- **T2.1** The key that an agent type signs its assertions with gets no token on
  its own.
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "refuses the grants no tree uses though the row lists them, and starts no device authorization"
  - Test: `apps/wire-suite/src/suites/authority-tree/root-grants.wire.test.ts`, "refuses client_credentials with unauthorized_client: no agent acts for nobody (§5.2)"
- **T2.2** Userinfo and the routes of a node take its token only with a proof under
  its key.
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "answers userinfo for the root under its own key alone, and never for a bearer leaf"
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "refuses %s with 401, and ends nothing"
- **T2.3** The token endpoint and introspection refuse a token of a tree that the
  ledger does not know.
  - Test: `apps/auth-server/src/app/authority-tree-ledger.integration.test.ts`, "refuses every mint in a tree the ledger does not know"
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "answers a token inactive when the ledger has no row of it"
- **T2.4** The keys and tokens of nodes stay in the memory of the broker, never on
  a disk or in an environment.
  - Issue: #1676, the broker's process and its socket.
  - Issue: #1677, keys that are never printed and are wiped after use.
  - Issue: #1682, the file of an agent type's key, which only the broker's user may read.
- **T2.5** The broker decides which node a process is and where a new one sits. No
  process names its own parent or type.
  - Issue: #1683, which finds the node of a caller from the kernel.
  - Issue: #1693, which decides the parent and the type of a new node.
- **T2.6** The key of an upstream app identity and the rules for handing out
  credentials are never on the machine of an agent.
  - Issue: #1667, where the signer alone holds the key.
  - Issue: #1716, the credential service, which applies the rules at QAuth.
- **T2.7** No login of the person lies where an agent could use it in place of its
  own credential.
  - Issue: #1757, the check before a session starts.
- **T2.8** A root that proves another key at a refresh is the agent it was: an end reaches
  what it got under either key, and what it started under each.
  - Test: `apps/auth-server/src/app/authority-tree-ledger.integration.test.ts`, "keeps a refresh in the root's node, whatever key it proves"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "ends a root that proved another key at a refresh as the one agent it is, with what it started under each"
- **T2.9** Residual risk: an agent can read, copy and replay what it is handed,
  within its ceiling and for as long as that credential lives. Two processes of
  one operating system user are kept apart only softly: one can make the other
  act. And one that reads both the key of an agent type and the refresh token of a
  root can go on as that root from any machine, under a key of its own, until the tree
  is ended. Userinfo asks the denylist and not the ledger, so it takes a token that has
  lost its row.

### T3: Replay

- **T3.1** A DPoP proof is good once, at QAuth and at a resource server that uses
  `resource-guard`.
  - Test: `apps/auth-server/src/app/routes/oauth/agent-type.flow.test.ts`, "refuses a used proof as it refuses any other client one"
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "refuses a proof that is sent again, with 401"
  - Test: `libs/sdk/resource-guard/src/lib/dpop.test.ts`, "refuses a replayed proof"
- **T3.2** The statement that starts an agent is good once, and for a minute at
  most.
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "takes an assertion once, also of four requests at once"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "refuses an assertion %s, with one event and no row"
- **T3.3** The client assertion of an agent type is good once, at whichever
  endpoint it is sent to.
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "takes one client assertion once, also of four requests at once and at another endpoint"
- **T3.4** Each token of a tree lives for minutes, and for less at a resource that
  an operator lists with a shorter window.
  - Test: `apps/auth-server/src/app/authority-tree-lifetimes.integration.test.ts`, "lets a root, a refreshed, a spawned and a narrowed token of a %s realm live %i seconds"
  - Test: `apps/auth-server/src/app/authority-tree-lifetimes.integration.test.ts`, "holds every token that names a listed resource to its window, the root and its refresh too"
- **T3.5** An agent type gets a token without a key for one listed resource alone,
  and gets nothing for it at QAuth.
  - Test: `apps/auth-server/src/app/agent-type-dpop.integration.test.ts`, "gives a narrow to the one listed resource as Bearer without cnf, and its row the key and the node of the parent"
  - Test: `apps/auth-server/src/app/agent-type-dpop.integration.test.ts`, "exchanges a bearer leaf for nothing: it is not for the agent"
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "binds a root for the listed resource alone, and each refresh of it: only a narrow is a bearer token"
- **T3.6** A credential of a platform is kept for one node, in memory, and is
  deleted when that node ends.
  - Issue: #1747, the git credentials of a node.
- **T3.7** Residual risk: a copy of a token works until it expires at a resource
  that does not check the proof. That is one of `AGENT_BEARER_LEAF_RESOURCES`, and
  one that has never heard of DPoP, such as a database. And `resource-guard` remembers
  used proofs in one process, unless it is given a store that its processes share.

### T4: Confused deputy

- **T4.1** Each agent has a token of its own, and a child may name one resource for
  it and no other.
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "gives a child the one resource it names, and no other (§2.1)"
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "refuses an audience %s, with invalid_target (§2.2.2)"
- **T4.2** A resource server that uses `resource-guard` takes no token that is for
  another one.
  - Test: `libs/sdk/resource-guard/src/lib/core.test.ts`, "rejects a wrong-audience token (no passthrough)"
- **T4.3** QAuth derives each credential it hands out from the token of the agent
  that asks, so that nobody is talked into a wider one.
  - Issue: #1716, the credential service.
- **T4.4** Residual risk: none that the record names. It will not hold on the
  pass-through leg of [ADR-016](#adr-016-decision-4-the-pass-through-leg), which
  hands out the person's own token.

### T5: AS outage

- **T5.1** While the ledger or the store of used proofs does not answer, no token
  is issued and nothing is spent.
  - Test: `apps/auth-server/src/app/authority-tree-ledger.integration.test.ts`, "hands out no token while its row cannot be written, and spends nothing"
  - Test: `apps/auth-server/src/app/agent-type-dpop.integration.test.ts`, "answers a correct request 503 with Retry-After while the store of used proofs fails, and spends nothing"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "answers 503 with Retry-After while the store of used assertions is down, and takes the same one once it is back"
- **T5.2** An end that the denylist could not take is an end all the same. A client
  or a node that revokes, and a person who ends an agent or withdraws a consent, is
  told so with a 503, and the denylist is repaired.
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "answers 503 with Retry-After while Redis takes no entry of the denylist, has every token inactive all the same, and the job fills the denylist once Redis is back"
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "answers 503 with Retry-After while Redis takes no entry of the denylist, with the grant and the tree ended"
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "answers 503 with Retry-After while Redis takes no entry of the denylist, and the job fills it once Redis is back"
  - Test: `apps/auth-server/src/app/account-agent-sessions.integration.test.ts`, "answers 503 while the denylist cannot be written, with every token inactive all the same, and 0 once it can"
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "answers 503 while the denylist cannot be written, with every token inactive all the same, and 200 once it can"
- **T5.3** The broker stops signing for a node once its process has ended, whether
  or not it reaches QAuth, and hands out nothing new while it does not.
  - Issue: #1706, the end of a node with its process.
  - Issue: #1698, where an outage ends no node and starts none.
- **T5.4** Residual risk: a resource server that verifies tokens by itself takes an
  ended one until it expires. An end that cannot reach QAuth waits for as long as
  the outage lasts. Whatever else ends a tree, such as the suspension of a client, leaves
  the denylist to the repair job and does not say when that cannot write it: until it
  has, userinfo takes a token of that tree.

### T6: Prompt injection

- **T6.1** An agent that is talked into more gets no scope, audience or right that
  its own token does not have, and no longer life.
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "refuses a scope %s, with invalid_scope (§2.1; RFC 6749 §5.2)"
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "refuses an audience %s, with invalid_target (§2.2.2)"
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "refuses a right %s, with invalid_authorization_details (§6, §8)"
  - Test: `apps/wire-suite/src/suites/authority-tree/child-limits.wire.test.ts`, "refuses an agent that narrows its own token a right the token does not have, with invalid_authorization_details (§6, §8)"
  - Test: `apps/auth-server/src/app/authority-tree-lifetimes.integration.test.ts`, "gives a child at most what its parent has left"
- **T6.2** Nor does it get what its type is not registered for, whatever its parent
  grants.
  - Test: `apps/auth-server/src/app/agent-task-part.integration.test.ts`, "refuses a child a right its type is not registered for, though its parent holds it"
  - Test: `apps/auth-server/src/app/token-exchange-registered-scopes.flow.integration.test.ts`, "refuses a scope the agent is not registered for, until the agent asks for less"
- **T6.3** It starts only the agents that an operator lets its type start, and the type
  of each agent above it, at most four deep and as many as the tree may have. It narrows
  its own token eight times in a row at most.
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "starts none of a type with an empty list, its own among them, though the aud names it"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "starts a lead below a lead four levels down, and no fifth"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "starts no fourth node of a tree, renews those it has, and starts one again once another has ended"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "starts nobody two levels down whom the consent step did not name as an agent, though the aud of the root names them"
  - Test: `apps/auth-server/src/app/authority-tree-actors.integration.test.ts`, "narrows a token eight times in a row and no ninth, and eight times again once it is renewed"
- **T6.4** It cannot say where it comes from: QAuth writes that, and reads no name
  of its own records from a request.
  - Test: `apps/auth-server/src/app/agent-task-part.integration.test.ts`, "starts a child with one of the two places and one of the two actions, and says which token caused it"
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "takes no name of its own records from a request: neither rights, nor agents, nor another tree"
- **T6.5** A resource server that uses `resource-guard` refuses a call whose token
  lacks the scope of the operation.
  - Test: `libs/sdk/resource-guard/src/lib/fastify-plugin.test.ts`, "returns 403 insufficient_scope with a step-up challenge for a missing scope"
- **T6.6** A platform credential has no permission beyond the rights of the token
  that asked for it.
  - Issue: #1716, the credential service.
- **T6.7** Residual risk: what an agent does within its ceiling. `purpose`, `task`
  and `session_ref` are its own words, and nothing is decided by them. A token that
  names no rights still has its scopes, and a resource server that goes by the rights
  must refuse it: `resource-guard` does not read them.

### T7: Forged attribution

- **T7.1** QAuth tells nodes apart by keys it verified, and not by what a program
  says of itself.
  - Test: `apps/auth-server/src/app/authority-tree-ledger.integration.test.ts`, "keeps the tokens of one client under one key in one node, and gives any other token its own"
- **T7.2** QAuth's own record of what an agent did names the agent as the actor.
  - Test: `apps/auth-server/src/app/authority-tree-actors.integration.test.ts`, "and the event of its own request names the agent as the actor, not the person"
- **T7.3** The person is shown the words of an agent as the words of an app, and as
  text.
  - Test: `apps/ceremony-app/src/screens/consent/consent-screen.test.ts`, "keeps the purpose and the session to one box, which says that the app wrote them"
  - Test: `apps/auth-server/src/app/authority-tree-details.flow.integration.test.ts`, "carries markup letter for letter to the page, which shows it as text"
- **T7.4** A report of an action counts only for a token that the ledger knows, and
  only from a registered resource or under the key of the node it is about.
  - Issue: #1708, the endpoint that takes the reports.
  - Issue: #1793, the reports of a node, signed with its key.
- **T7.5** The public page of an agent says what it attests and what it does not.
  - Issue: #1666, the public profile.
- **T7.6** The model and the reason that an agent reports are shown as unverified.
  - Issue: #1735, what the owner reads of their agents' actions.
- **T7.7** Residual risk: outside the ledger, a name is a claim. Anybody can write
  the name of an agent into a commit, and a model name is a program's word.

### T8: Approval fatigue

- **T8.1** An agent may ask only with a scope for it, which no approval gives.
  - Issue: #1699, the scope `agent:request`.
- **T8.2** A tree has a budget of requests, and the person can mute one or block
  for good.
  - Issue: #1752, the budget, the mutes and the standing blocks.
- **T8.3** The page shows the request as QAuth recorded it, and the words of the
  agent apart.
  - Issue: #1777, the approval page.
- **T8.4** An approval is for one request of one node and for a bounded time, and
  is not passed down.
  - Issue: #1722, the token that an approval gives.
  - Issue: #1737, the window of an approval and its renewal.
- **T8.5** Residual risk: a person who approves what they should not.

## Decisions of ADR-015

### ADR-015 Decision 1: The end of a root's grant ends its tree

- **015-1.1** Whatever revokes the refresh token of a root ends its tree, in the
  same transaction.
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "ends with its children, and records why: %s"
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "has its tokens inactive and on the denylist once its refresh token is revoked or its consent withdrawn"
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "keeps the consent and the tree when the walk fails"
- **015-1.2** No token of the tree outlives its end in a race with it.
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "leaves no live descendant when a spawn races the walk"
  - Test: `apps/auth-server/src/app/authority-tree-revocation.integration.test.ts`, "leaves no live refresh token when a refresh races %s, and neither ends in a deadlock"
  - Test: `apps/auth-server/src/app/authority-tree-client-end.integration.test.ts`, "leaves no live token when a refresh of a root races %s, and neither ends in a deadlock"
  - Test: `apps/auth-server/src/app/authority-tree-client-end.integration.test.ts`, "gives no node to a type that is %s while its exchange is under way"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "gets no token when the end comes before its row is written"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "ends with that one when the end waits for its row"
- **015-1.3** The deletion of a client or of an account ends its trees.
  - Test: `apps/auth-server/src/app/authority-tree-client-end.integration.test.ts`, "ends the tree the deleted type is the root of, and in another its node with what is below it"
  - Test: `apps/auth-server/src/app/authority-tree-client-end.integration.test.ts`, "has every tree of a deleted account inactive, and says why it ended"
  - Test: `libs/infra/db/src/lib/repositories/agent-client-end.integration.test.ts`, "keeps the client, its mode and the account when the walk fails"
- **015-1.4** A person who signs out of a browser keeps their trees, and not a
  family that is in no tree or whose client is no agent any more.
  - Test: `apps/auth-server/src/app/authority-tree-sign-out.integration.test.ts`, "leaves the tree of an agent alone and ends an app of the same sign-in: %s"
  - Test: `apps/auth-server/src/app/authority-tree-sign-out.integration.test.ts`, "ends an agent’s refresh token in no tree, and the tree of a client that is no agent any more: %s"
  - Test: `apps/auth-server/src/app/authority-tree-sign-out.integration.test.ts`, "leaves the tree alone when the app of a session that no browser holds signs out of it"
- **015-1.5** The call that ends every session of a person also ends what could
  still start a tree: a family in none, and a code that was issued before.
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "ends three trees and an agent in none, and leaves an ordinary app and the browser session"
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "refuses afterwards what an agent was given before, and takes what it is given after"
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "leaves no live tree of a code that is redeemed"
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "leaves no live tree of an ordinary app’s token that is exchanged"
- **015-1.6** An agent type takes nothing out of its tree that an end would not reach:
  it gets no ID-JAG.
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "refuses an agent type an ID-JAG, and gives one to an agent client without a mode"
- **015-1.7** A tree that ended while the switch was off does not come back with it.
  - Test: `apps/auth-server/src/app/authority-tree-tokens.integration.test.ts`, "ends the trees of before for good, and leaves an ordinary client alone"
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "ends the family of a tree for a repeat, as before"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "brings back no agent of a tree that ended meanwhile, and goes on with one that nobody refreshed"
- **015-1.8** Residual risk: a resource server that verifies tokens by itself takes
  one until it expires. The switch itself ends a tree at its next refresh alone: one that
  nobody refreshes while it is off goes on once it is on again, also where its client
  revoked an access token of it meanwhile. An approval that gave no refresh token has no grant that
  could end: its tree goes on until its access tokens expire. An ID-JAG that an agent
  client without a `max_agent_mode` got in a tree names no tree, and what another
  authorization server gives for it is outside.

### ADR-015 Decision 2: A tree only shrinks after consent

- **015-2.1** A refresh issues no audience that the person did not approve, and
  none that the client has lost since.
  - Test: `apps/auth-server/src/app/authority-tree-tokens.integration.test.ts`, "issues at a refresh what the consent gave and the client still has, and refuses one with nothing left"
  - Test: `apps/auth-server/src/app/authority-tree-tokens.integration.test.ts`, "issues at a refresh no audience a token mapper adds since the consent"
  - Test: `apps/auth-server/src/app/spawn-allowlist.integration.test.ts`, "gives the next refresh no type added to the list since the consent, and none taken off it"
- **015-2.2** A lowered `max_agent_mode`, or a cleared `is_agent`, ends each live
  node above the new cap.
  - Test: `libs/infra/db/src/lib/repositories/agent-client-end.integration.test.ts`, "ends the node above the new one, and leaves the one within it, for the write of the %s"
  - Test: `libs/infra/db/src/lib/repositories/agent-client-end.integration.test.ts`, "ends every node that holds a mode once the client is no agent, or keeps no mode"
  - Test: `apps/auth-server/src/app/admin-realm-import-apply.integration.test.ts`, "ends the agent nodes of the clients it deletes and lowers, and its plan says how many (#1725)"
- **015-2.3** A refused renewal ends the node. The broker never asks again for
  less.
  - Issue: #1698, the renewals of the broker.
- **015-2.4** An answer to a refresh that was lost on the way is no theft. The refresh
  token is taken again for a minute from its first use, under the same key and while
  nobody used that answer. Any other second use ends the tree, but a token that is itself
  bound to a key is just refused under another.
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "gives a pair that works, leaves the lost one dead, and the tree with its children alive"
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "takes a second repeat, and counts the minute from the first rotation"
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "ends the tree as a replay when it %s"
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "leaves the tree alive with one live refresh token when one is sent three times at once"
  - Test: `apps/auth-server/src/app/authority-tree-repeated-refresh.integration.test.ts`, "gives no more scope than the first refresh left, and ends nothing for asking"
  - Test: `apps/wire-suite/src/suites/authority-tree/revocation.wire.test.ts`, "ends the whole tree, the newest refresh token with it (§4.14.2)"
- **015-2.5** Residual risk: a cap that is lowered in the database by hand ends the
  nodes above it too, but takes no lock, so an exchange that is under way may still give
  such a node a token. A metadata document that stops declaring `is_agent` ends nothing
  until the person signs out. A right that an operator takes away stays on the tokens
  that have it, and a root keeps what was approved until its grant ends. An agent type that
  an operator adds to a list, and a client of a list that becomes an agent type, waits for
  the next approval, unless the `audience` of the root named it already: the person then
  saw it among the places and not among the agents. One that an operator takes off the list
  of an agent may still be started by an agent below that one, whose own list has it, until
  the token of that one expires. And
  a call of a resource with the access token of a lost answer is not seen, so the refresh
  token is taken once more after one.

### ADR-015 Decision 3: Owner routes run the management guard

- **015-3.1** No token of a tree manages anything: each route of the owner refuses
  a root, a node and a leaf, and so do the developer and the admin API.
  - Test: `apps/auth-server/src/app/account-agent-sessions.integration.test.ts`, "refuses a root, a node and a leaf token of the person’s own tree on each route"
  - Test: `apps/auth-server/src/app/account-agents.integration.test.ts`, "are no agent’s to read or change: its tokens are refused on every route"
  - Test: `apps/auth-server/src/app/helpers/family-token.test.ts`, "is refused on the %s family while the tree is on, a root without `act` included"
  - Test: `apps/auth-server/src/app/account-agents.integration.test.ts`, "is refused on every operation of %s"
- **015-3.2** Each route of the owner touches the rows of that person alone.
  - Test: `apps/auth-server/src/app/account-agent-sessions.integration.test.ts`, "is 404 to a read of another person, whose end of it counts 0 like one of an unknown and of an ended id"
  - Test: `apps/auth-server/src/app/account-agents.integration.test.ts`, "are 404 to anybody else on every route, and stay as they are"
- **015-3.3** A node's routes refuse the person. A node ends itself and what is
  below it, and nothing above it, beside it or in another tree.
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "refuses the person's own account API token with 401, as Bearer and bound to a key"
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "answers a child that names its parent, its sibling or its tree 200, and changes nothing"
  - Test: `apps/auth-server/src/app/routes/agent/agent.test.ts`, "answers 200 and ends nothing for a child that names %s"
- **015-3.4** Introspection names the key and the scopes of no other token of a tree,
  unless a live node of that tree asks. An agent that fails to prove itself as one is
  refused, and is told nothing of the token it asks about.
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "names no node's key but the one the token itself is bound to"
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "tells it the key and the scope of each token above its own"
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "tells a node of another tree of the same type and person neither"
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "tells a client of the same type that shows no token of its own neither"
  - Test: `apps/auth-server/src/app/authority-tree-introspection.integration.test.ts`, "refuses a node that shows a token %s, and says nothing of the token it asks about"
- **015-3.5** The routes of a person's agent sessions take a token of the account API in
  that person's own hand: no other credential of theirs, and none of an administrator who
  acts for them.
  - Test: `apps/auth-server/src/app/account-agent-sessions.integration.test.ts`, "refuses every other credential of the person on each route, and ends nothing"
  - Test: `apps/auth-server/src/app/account-agent-sessions.integration.test.ts`, "asks for no fresh sign-in on any route, and refuses an act chain on each"
  - Test: `apps/auth-server/src/app/admin-act-chain-tokens.integration.test.ts`, "is refused on each route of the person’s agent sessions, which are no admin’s"
- **015-3.6** The routes of the owner that come later run the same guard.
  - Issue: #1723, the raise of an agent's root ceiling.
  - Issue: #1746, the bindings of an agent.
  - Issue: #1762, the requests, windows, mutes and blocks of remote approval.
- **015-3.7** Residual risk: a stolen session of the account console is the owner,
  as it was before the tree.

### ADR-015 Decision 4: Agent types authenticate by a strict client assertion

- **015-4.1** At each endpoint that authenticates a client, an agent type's
  assertion names the issuer alone in `aud` and has its explicit type.
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "takes the strict assertion of an agent type at the token endpoint, and no looser one"
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "refuses an untyped assertion at introspection and at revocation too"
  - Test: `apps/auth-server/src/app/routes/agent/agent.test.ts`, "lets nobody in with %s"
  - Test: `apps/auth-server/src/app/helpers/client-assertion.test.ts`, "refuses the token endpoint URL as aud under the stricter options too"
- **015-4.2** An agent type never authenticates by a secret, and none is stored
  that could.
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "refuses the right secret of an agent type stored with %s, and hashes nothing"
  - Test: `apps/auth-server/src/app/agent-types.integration.test.ts`, "by no path with %s, and each names the member"
- **015-4.3** The endpoint of remote approval holds every client to the rule.
  - Issue: #1709, the backchannel authentication endpoint.
- **015-4.4** Residual risk: the key of the type on a machine, as T2 has it. An
  operator limits it to one machine with a key for each.

### ADR-015 Decision 5: A bound subject is exchanged only under its own key until GATE 3d

- **015-5.1** A bound token without a statement of its holder is exchanged under
  its own key alone, with the switch on and off.
  - Test: `apps/auth-server/src/app/agent-type-dpop.integration.test.ts`, "refuses a bound subject token under another key and without a proof, and writes no row for either"
  - Test: `apps/auth-server/src/app/spawn-assertion.integration.test.ts`, "answers a request with a spawn assertion as one without it"
- **015-5.2** Residual risk: none any more. The record accepted that no agent could
  start another under a key of its own before GATE 3d, and that gate is built.

### ADR-015 Decision 6: Every added route names its own rate limit

- **015-6.1** A node's routes have limits of their own, for an address and for the
  nodes of one type in a tree.
  - Test: `apps/auth-server/src/app/routes/agent/agent.test.ts`, "takes 60 calls of a route from an address in a minute, whoever makes them"
  - Test: `apps/auth-server/src/app/routes/agent/agent.test.ts`, "takes 30 calls of a route from the nodes of a client in a tree in a minute, from whatever address"
- **015-6.2** The owner's routes have a count for each person or each sign-in,
  which nobody else at the same address uses up.
  - Test: `apps/auth-server/src/app/account-agents.integration.test.ts`, "are counted by person: a call over the route’s limit is 429"
  - Test: `apps/auth-server/src/app/routes/account/request-counts.test.ts`, "gives each person, and each sign-in of one, a count of its own"
- **015-6.3** A 429 ends nothing at QAuth, and the broker reads it as no refusal.
  - Test: `apps/auth-server/src/app/authority-tree-node-revocation.integration.test.ts`, "answers a call past the limit of %s 429 and ends nothing, and the same call in the next minute ends the node"
  - Issue: #1698, where a 429 ends no node of the broker.
- **015-6.4** The call that ends every session of a person is never refused for a
  limit.
  - Test: `apps/auth-server/src/app/account-agent-sessions-revoke-all.integration.test.ts`, "refuses a read once it is used up, and never this call"
  - Test: `apps/auth-server/src/app/routes/account/request-counts.test.ts`, "neither counts nor refuses the emergency stop of a person with a good token (#1727)"
- **015-6.5** The endpoint of remote approval has its own limits and tells a client
  how often to ask.
  - Issue: #1709, the endpoint and its limits.
  - Issue: #1722, the answer to one that asks too soon.
- **015-6.6** Residual risk: every broker behind one address shares the limit of
  the token endpoint. A program at the same address, or another agent of the type
  in the tree, can use up the counts of a node's routes and so hold an end off.

### ADR-015 Decision 7: What an approval can lift

- **015-7.1** A request above the mode cap of the type, outside the audience of the
  node or for a listed bearer resource is refused, and nobody is notified.
  - Issue: #1709, which refuses before it files anything.
- **015-7.2** The same is asked again each time an approval gives a token.
  - Issue: #1722, the token that an approval gives.
  - Issue: #1737, its renewals.
- **015-7.3** Residual risk: none new. What a type is not registered for stays
  refused, whoever approves.

### ADR-015 Decision 8: An agent owner is a verified account

- **015-8.1** Nobody owns an agent through an identity that was not proved, one
  case for each way an account is created, whatever `REQUIRE_VERIFIED_ACCOUNT`
  says.
  - Test: `apps/auth-server/src/app/verified-owner.integration.test.ts`, "password: no owner while the address is unconfirmed, though REQUIRE_VERIFIED_ACCOUNT=false lets it sign in; the refusal is recorded"
  - Test: `apps/auth-server/src/app/verified-owner.integration.test.ts`, "webauthn: a passkey-only account with no email address is a verified owner"
  - Test: `apps/auth-server/src/app/verified-owner.integration.test.ts`, "wallet: an account whose primary identity QAuth's verifier accepted is a verified owner"
  - Test: `apps/auth-server/src/app/verified-owner.integration.test.ts`, "oidc_*: no owner while the provider's switch is off, whatever the credential says"
  - Test: `apps/auth-server/src/app/verified-owner.integration.test.ts`, "an unverified account that adds a passkey later is still no verified owner"
- **015-8.2** The account API creates no agent for such an account.
  - Test: `apps/auth-server/src/app/account-agents.integration.test.ts`, "is no account whose address was never confirmed, which is recorded once"
- **015-8.3** Nor does it root a tree in an agent, bind one to a platform, or
  approve a request.
  - Issue: #1696, a tree that is rooted in a named agent.
  - Issue: #1746, the binding of an agent.
  - Issue: #1763, the channels that an owner registers.
  - Issue: #1764, the passkey that approves a request.
- **015-8.4** Residual risk: a mailbox or a device that the person loses after the
  proof goes unnoticed.

### ADR-015 Decision 9: A transfer is an offer the named user accepts

- **015-9.1** An offer changes nothing until the named person accepts it. That
  moment changes the owner and ends the trees of the agent, in one transaction.
  - Issue: #1806, the transfer of an agent, in v0.6. Until then an agent keeps its owner.
- **015-9.2** Residual risk: the tokens of the trees that were ended run out after
  the acceptance, as the activity of the previous owner.

### ADR-015 Decision 10: Approve from a separate device

- **015-10.1** The approval page recommends a separate device, and says why.
  - Issue: #1777, the approval page.
- **015-10.2** Residual risk: an agent that controls the machine can type a PIN
  there. WebAuthn cannot enforce another device, and QAuth cannot detect the same
  one.

### ADR-015 Decision 11: No consent skip for an agent root

- **015-11.1** Each new root of an agent shows the consent screen, whatever consent
  is stored, and `prompt=none` is refused.
  - Test: `apps/auth-server/src/app/authority-tree-consent.integration.test.ts`, "shows it the consent step each time, and starts a tree only once the person allows, with $waiver"
  - Test: `apps/auth-server/src/app/authority-tree-consent.integration.test.ts`, "answers its prompt=none with consent_required and starts nothing, with $waiver"
- **015-11.2** Neither the authorization challenge endpoint nor the device grant
  goes past the screen for an agent type: both refuse it.
  - Test: `apps/auth-server/src/app/authority-tree-consent.integration.test.ts`, "gives it no code, even with a first-party profile on its row"
  - Test: `apps/auth-server/src/app/authority-tree-consent.integration.test.ts`, "gives it no device code"
- **015-11.3** The screen shows the whole tree that the approval starts. One that it
  cannot show whole, or that changed while the person read, gives no code.
  - Test: `apps/auth-server/src/app/authority-tree-ceiling.flow.integration.test.ts`, "shows both agents, both places and both actions, and the token may do that and no more"
  - Test: `apps/auth-server/src/app/authority-tree-ceiling.flow.integration.test.ts`, "refuses a ceiling over the step’s limits at the redirect URI, signed in or not, and starts no interaction"
  - Test: `apps/auth-server/src/app/authority-tree-ceiling.flow.integration.test.ts`, "gives no code and asks again when %s while the person reads"
  - Test: `apps/auth-server/src/app/authority-tree-root-attacks.integration.test.ts`, "issues a root with %s for the places its consent step showed, also where a token mapper adds one"
  - Test: `apps/auth-server/src/app/authority-tree-gate-attacks.integration.test.ts`, "starts nobody two levels down whom the consent step did not name as an agent, though the aud of the root names them"
- **015-11.4** Residual risk: the rule is for the authorization code flow alone. An
  agent that exchanges the token of an ordinary app starts a tree with no screen of
  its own: the person approved that app. It starts another with each exchange until
  that token expires, also after the person ended the one before. An enterprise's ID-JAG gives an agent
  client without a `max_agent_mode` a person's token, in no tree, under the
  enterprise's policy.

## Decisions of ADR-016

Nothing of this record is built.

### ADR-016 Decision 1: A public platform identity per agent

- **016-1.1** An agent is bound only to an identity that is assigned to its owner,
  and that is asked again each time a credential is handed out.
  - Issue: #1746, the binding.
  - Issue: #1667, the identities that an operator assigns.
  - Issue: #1755, the key that an owner uploads.
- **016-1.2** The identity may have another name than the agent, and the public
  profile names it.
  - Issue: #1666, the public profile.
- **016-1.3** Residual risk: an operator who assigns a key to the wrong owner.

### ADR-016 Decision 2: Foreign installations are removed

- **016-2.1** A credential is handed out only on an account that the owner listed,
  by the number the platform gave it and not by its name.
  - Issue: #1756, the list and the check at each vend.
- **016-2.2** An installation on any other account is removed. A notice of the
  platform starts that and proves nothing.
  - Issue: #1769, the sweep and the webhook.
- **016-2.3** Residual risk: what an agent does on a listed account within its
  ceiling, and the volume of notices that anybody can send.

### ADR-016 Decision 3: Resource reach, and approval-only resources

- **016-3.1** Each request to a platform names its resources and its permissions,
  and one that would name none is refused.
  - Issue: #1716, the credential service.
  - Issue: #1745, the first platform adapter.
- **016-3.2** A resource that the owner closed stays closed, whatever a tree holds
  and however its name is spelled.
  - Issue: #1770, the closed resources.
- **016-3.3** One approval opens it for one credential, or for a window.
  - Issue: #1785, what an approval opens.
  - Issue: #1761, one credential for one approval.
- **016-3.4** Residual risk: a credential can be read while it lives. The key of
  the identity, and a login of the person on the machine, go past the credential
  service. And an owner may approve what they should not.

### ADR-016 Decision 4: The pass-through leg

- **016-4.1** The person's own token is handed out only for its own scope, until an
  end date, and each time is logged.
  - Issue: #1809, the pass-through leg, in v0.6.
- **016-4.2** Residual risk: whoever holds the token has the person's full rights
  on the platform until it is rotated or expires. A forged `Agent:` line is found
  later and not prevented. In `development` no fresh login is asked for.

### ADR-016 Decision 5: `handle@issuer`

- **016-5.1** Outside its realm an agent is always `handle@issuer-host`, and its
  profile on that host is what its name rests on.
  - Issue: #1666, the public profile.
- **016-5.2** Residual risk: a name on a platform goes to whoever takes it first,
  and a reader may ignore the host.

### ADR-016 Decision 6: Authorship and signing

- **016-6.1** The author of an agent's commit is the identity of its binding, and
  an agent cannot sign off for a person.
  - Issue: #1771, the author and the trailers of a commit.
- **016-6.2** Residual risk: commits are unsigned, so a third party cannot verify
  an author without asking QAuth.
