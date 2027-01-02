---
title: Agent Authorization
description: How an AI agent acts on behalf of a user — the is_agent client type, RFC 8693 token exchange, scope modes, step-up authentication, and per-agent audit.
sidebar:
  order: 6
lastVerified: '2027-01-02'
---

> ADR-007 §2 · epic #181 · the agent-native authorization layer.

QAuth is an OAuth 2.1 authorization server for MCP servers and AI agents. The
[MCP Quickstart](/integrate/mcp-quickstart/) and [OAuth 2.1 Flow](/integrate/oauth-flow/) cover
the generic handshake any client uses. **This guide covers the agent-native
layer on top of it** — the five pieces that let an autonomous agent act _on
behalf of_ a user with bounded, auditable authority:

1. [**Agent client type** (`is_agent`)](#1-agent-client-type-is_agent) — marking a
   client as an agent, and why the flag is treated as untrusted.
2. [**Token Exchange** (RFC 8693)](#2-token-exchange-rfc-8693--on-behalf-of-delegation) —
   exchanging a user's token for a delegated one carrying an `act` (actor) claim.
3. [**Scope modes**](#3-scope-modes-readonly--admin--exec) — `agent:readonly` /
   `agent:admin` / `agent:exec` reserved scopes bounded by an operator-set cap.
4. [**Step-up authentication**](#4-step-up-authentication-before-dangerous-operations) —
   forcing fresh auth / re-consent before dangerous operations.
5. [**Per-agent audit**](#5-per-agent-action-audit) — what every delegated action
   records.

The unifying principle is **default-deny on untrusted input**: a client can
_claim_ to be an agent, but every capability that claim would unlock is gated by
an independent, server-side criterion. A client that omits `is_agent` to dodge
controls simply is not an agent and gets nothing extra; a client that asserts it
still cannot exceed what an operator provisioned for it.

---

## 1. Agent client type (`is_agent`)

An **agent** is an OAuth client whose `oauth_clients.is_agent` column is `true`.
There are three ways it is set, all of which write the same column:

| Path                                       | How                                                                                                                                                   |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Dynamic Client Registration** (RFC 7591) | Send `"is_agent": true` in the `POST /oauth/register` body. Optional boolean, defaults to `false`; echoed back in the response as `"is_agent": true`. |
| **Client ID Metadata Documents** (CIMD)    | Include `"is_agent": true` in the hosted metadata document the `client_id` URL resolves to.                                                           |
| **Seed / operator provisioning**           | Set `"is_agent": true` on a client entry in the `seed-oauth-clients` manifest.                                                                        |

Register an agent via DCR:

```bash
curl -s -X POST http://localhost:3000/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "My Agent",
    "grant_types": ["client_credentials"],
    "response_types": [],
    "token_endpoint_auth_method": "client_secret_basic",
    "is_agent": true
  }' | jq
# → { "client_id": "…", "client_secret": "…", "is_agent": true, … }
```

> ℹ️ **Ask for the delegation grant explicitly.** The registration above gets you
> a client, but §2's on-behalf-of delegation additionally requires
> `urn:ietf:params:oauth:grant-type:token-exchange` in `grant_types` — `POST
> /oauth/token` gates delegation on `client.grantTypes.includes(...)`, so a
> client without it is refused with `unauthorized_client`:
>
> ```jsonc
> {
>   "client_name": "My Agent",
>   "grant_types": [
>     "client_credentials",
>     "urn:ietf:params:oauth:grant-type:token-exchange",
>   ],
>   "response_types": [],
>   "token_endpoint_auth_method": "client_secret_basic",
>   "scope": "read:docs",
>   "is_agent": true,
> }
> ```
>
> Three constraints to know:
>
> - **Register the scopes the agent delegates**, here `read:docs`. With the
>   Authority Tree on, a delegated token holds no scope the agent is not
>   registered for (see §2). Registration drops a scope that the realm's
>   allowlist for dynamic registration lacks, and by default it has the OpenID
>   Connect scopes and `offline_access` alone. So check `scope` in the response,
>   and have the operator add a missing scope to this one client
>   ([Change a client](/operate/clients/#change-a-client)). The allowlist
>   ([`registration.dynamicRegistrationAllowedScopes`](/reference/realm-policies/))
>   is not the place for it, unless any client may have the scope: while
>   registration is open, anyone can register a client with a scope on that list,
>   and get a token with it through `client_credentials`, with no user involved.
> - **The client must be confidential.** Token exchange authenticates the agent
>   through the confidential client-auth path, so
>   `token_endpoint_auth_method: "none"` is refused at registration rather than
>   at every exchange. On CIMD, where a client is public unless it publishes a
>   key set for `private_key_jwt`, the grant is dropped from the materialised row
>   instead — CIMD documents describe a client across every AS it talks to, so an
>   unusable-here grant is not an error.
> - **`response_types` must be `[]`** for a token-endpoint-only registration.
>   That is not specific to this grant — `client_credentials` alone needs it too,
>   because the normalizer refuses a `code` response type without the
>   `authorization_code` grant.
>
> Holding the grant confers no authority by itself. The exchange still requires a
> valid subject token you already hold, preserves-or-narrows its scope and
> audience, and clamps any reserved `agent:*` scope to the operator-set
> `max_agent_mode` — which self-registration never sets. See §2.
>
> _(Before #381 this was impossible: the grant was advertised and enforced but
> rejected by every provisioning path, so it had to be written straight into the
> `oauth_clients.grant_types` JSONB column.)_

### An agent's owner is a verified account

A registration that carries a developer's access token (the developer portal's
token, with `qauth:developer:write`) makes the developer the client's owner.
For an agent client that makes the developer the owner of an agent, and only a
**verified account** may own one (ADR-015 Decision 8). An account is verified
when the identity it was created with — its primary identity — is proved:

| The account was created with | It is verified when                                                                         |
| ---------------------------- | ------------------------------------------------------------------------------------------- |
| a password                   | the code mailed to its address was entered                                                  |
| a passkey                    | its registration checked the authenticator's user-verification flag                         |
| a wallet credential          | always: only QAuth's own verifier writes one                                                |
| an upstream provider         | the realm has the provider on, and the provider's "accounts count as verified" switch is on |

An upstream provider is an OpenID Connect provider of the realm or a sign-in
plugin. The realm's stored settings of it decide, so every process of the
deployment gives the same answer. Those of a plugin you removed from the
deployment stay, and the accounts it created count while they are on.

A credential added later never counts: an account created with an unconfirmed
address stays unverified after it adds a passkey. A password account is found
and reset by its address, so a key added later proves who holds the account but
not that the address is theirs; counting it would let someone who registered
another person's address keep the account from its owner. `REQUIRE_VERIFIED_ACCOUNT`,
which only decides whether an unconfirmed password account may sign in, plays
no part. Otherwise the registration is refused with `403`
`{"error": "access_denied"}`, no client is created, and the refusal is recorded
as the `user.agent_ownership_refused` event on the account, with the reason. A
registration with no token has no owner and is not checked.

The same rule decides who creates an agent of their own through the account API
([`POST /account/v1-rc.1/agents`](/integrate/api-reference/#post-accountv1-rc1agents)),
and who gives a program access [as that agent](#name-the-persons-own-agent).

### `is_agent` is self-asserted and untrusted

`is_agent` is **client-controlled input** — the client sets it in its own DCR
body or CIMD document. QAuth therefore **never trusts it alone**. It is read
through a fail-closed accessor (`isAgentClient(client)`, which is true only for
an explicit `isAgent === true`, never a missing/null value), and on its own it
gates nothing dangerous. Every agent capability requires a _second_,
**server-side** condition:

- **Token Exchange** additionally requires confidential-client authentication
  _and_ that the subject token was minted for this agent (see §2).
- **Scope modes** additionally require an operator-set `max_agent_mode` cap that
  covers the requested mode (see §3) — and that cap is **not** accepted from the
  client's own registration request.

The safe outcome is the same whether a client lies, omits, or sends a malformed
value: no agent privilege.

### An agent type while the Authority Tree is on

An **agent type** is an agent client whose `max_agent_mode` an operator set
(§3). A client cannot make itself one: neither registration nor a metadata
document sets the mode. The program that holds its key runs unattended, so the
Authority Tree
([ADR-014](/reference/records/adr/014-agent-authority-tree/)) makes sure that
the key alone gets no token. The operator turns that on with
`AUTHORITY_TREE_ENABLED`, which is off by default.

:::caution[Turning it on stops an agent type that uses a secret or `client_credentials`, or sends no DPoP proof]
Such an agent gets `invalid_client`, `unauthorized_client` or `invalid_dpop_proof`
from that moment, whatever its registration says. Before you turn the switch on,
[list the clients it would stop](/operate/clients/#agent-clients-and-the-authority-tree)
and change them.
:::

While it is on, an agent type:

- **authenticates with a client assertion and nothing else**
  (`private_key_jwt`, RFC 7523). A secret and a bare `client_id` are
  `invalid_client`. The assertion is stricter than another client's:

  | Part         | An agent type                                            | Another client                  |
  | ------------ | -------------------------------------------------------- | ------------------------------- |
  | header `typ` | `client-authentication+jwt` (RFC 10070 §4)               | the same, `JWT`, or left out    |
  | `iat`        | required                                                 | may be left out                 |
  | `exp`        | at most 60 seconds after `iat`                           | at most 300 seconds after `iat` |
  | `aud`        | the realm's issuer alone, never the token endpoint's URL | the same                        |
  | `jti`        | required, good once                                      | the same                        |

- **uses only the grants of a tree**: `authorization_code`, `refresh_token` and
  token exchange. Every other grant, `client_credentials`, `jwt-bearer` and
  `device_code` among them, is `unauthorized_client`, and so is
  `POST /oauth/device_authorization`.
- **gets no ID-JAG** from a token exchange: `invalid_request`.
- **sends a DPoP proof with each token request**, and gets tokens that are bound
  to the key of that proof ([below](#the-key-an-agent-types-tokens-are-bound-to)).

The rules for the assertion hold at the revocation and introspection endpoints
too, where an agent type authenticates as well.

```jsonc
// The header and the claims of an agent type's assertion.
{ "alg": "ES256", "typ": "client-authentication+jwt", "kid": "worker-1" }
{
  "iss": "worker", // the client_id
  "sub": "worker",
  "aud": "https://auth.example.com", // the issuer, and nothing else
  "iat": 1798761600,
  "exp": 1798761660,
  "jti": "0f8c1c2e-6d0b-4c56-9d0c-3f1c1b0a7a55",
}
```

**Treat `503 temporarily_unavailable` as "try again".** QAuth accepts an
assertion once and a DPoP proof once, and answers so while it cannot tell whether
one was used. Nothing was issued. Wait the seconds `Retry-After` names, then send
a new assertion and a new proof, each with a new `jti`. While Redis is down
altogether, the rate limits fail before QAuth reads the assertion, and every client
gets `500 server_error`: try again after that too.

An agent client without a `max_agent_mode`, and every client that is no agent,
authenticates and uses its grants as before. Two rules of the switch are for every
agent, with a mode or without: a delegated token holds
[only scopes the agent is registered for](#ask-for-less-than-the-subject-token-holds),
and a refresh issues
[no audience that the person's approval did not](/operate/clients/#agent-clients-and-the-authority-tree).

### The key an agent type's tokens are bound to

While the Authority Tree is on, every token of an agent type is bound to a DPoP
key (RFC 9449): `token_type` is `DPoP`, and the token names the key in `cnf.jkt`.
Whoever copies the token cannot get another one for it without the key, nor use it
at a resource server that checks the proof. So each token request of an agent type,
for a code, a refresh or an exchange, carries a proof in the `DPoP` header. Without one it is `400 invalid_dpop_proof`, also when the client's
registration says `dpop_bound_access_tokens: false`.

The proof has to carry a nonce of the server (RFC 9449 §8). The first request has
none, so it takes two:

1. Send the request with a proof. The answer is `400 use_dpop_nonce`, with a nonce
   in the `DPoP-Nonce` header. Nothing was issued, and the code or the refresh
   token is not spent.
2. Send it again with **a new proof that carries the nonce and a new client
   assertion**. Each needs a `jti` of its own. The first assertion was used up by
   the first request, since QAuth authenticates the client before it reads the
   proof: the same one again is `401 invalid_client`.

Each answer to a request whose proof was accepted has the next nonce in
`DPoP-Nonce`. Keep it for the next request, and you need the first step again only
when a nonce is too old.

```jsonc
// The header and the claims of the proof in the second request.
{ "alg": "ES256", "typ": "dpop+jwt", "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } }
{
  "htm": "POST",
  "htu": "https://auth.example.com/oauth/token",
  "iat": 1798761600,
  "jti": "a2f4c6e8-1b3d-4f5a-8c7e-9d0b1a2c3e4f", // not the assertion's
  "nonce": "…", // the value of DPoP-Nonce
}
```

Keep the DPoP key apart from the key that signs the assertions. The assertion's
key is the agent type's, and every process of it uses the same one. The DPoP key
belongs to one process: make a new one for each, and never write it where a model
can read it.

An exchange of a token that is bound to a key takes a proof under that same key.
Another key is `invalid_request`, unless the agent that holds the token
[signed for it](#start-another-agent), and no proof is `invalid_dpop_proof`. A refresh may
prove another key, and the new token is then bound to that one: what protects the
refresh token is the client assertion.

### When the answer of a refresh is lost

A process sleeps or changes networks, and the answer of a refresh never arrives. QAuth may
have rotated the refresh token by then, and the one you hold is the old one. With the
Authority Tree on, the agent the person approved sends it again:

- **the same refresh token, under the same DPoP key**;
- a new client assertion and a new proof, each with a `jti` of its own, as in every request;
- within **60 seconds** of the first refresh, however often you repeat it;
- **one request at a time**. Give the first one some seconds to fail, and close its
  connection before you send the next. QAuth may still be working on it: a request that
  gets to the token only after you used the answer of the next one is a replay.

The answer is a new pair, for the scopes and resources the first request left. The pair you
never got is dead: its access token is inactive at once, and nothing is exchanged from it.
Should both answers arrive after all, use the later one and drop the other. To ask for more
scope than the first request left is `invalid_scope`, and ends nothing.

Everything else is a second use of a refresh token, which looks like theft: it ends
[the whole tree](#when-the-approval-ends) and is refused with `invalid_grant`. That is a
repeat after the 60 seconds, under another key or without a proof, one of an older refresh
token, and one after something came of the first answer: its refresh token was used, or an
agent was started or a token narrowed with its access token. So when a minute has passed
without an answer, do not send the old token: ask the person again.

For an agent in no tree, and for every other client, a refresh token that was used is used
up, and a repeat ends its whole family
([Refresh Token](/integrate/oauth-flow/#refresh-token-rotation)).

The operator sees each repeat as the event
[`token.refresh_repeated`](/reference/events/#tokenrefresh_repeated-v1-rc0). Many of them
from one agent mean that answers get lost on their way to it.

### A token for a resource that takes only `Bearer`

Some resources take a bearer token and refuse a bound one. An MCP server built on
`@qauth-labs/resource-guard` does with its `dpop` option at `off`. With `accept` it
does too when the MCP client in between can send only `Authorization: Bearer`, since
no proof comes with the token. The operator lists such a resource in
[`AGENT_BEARER_LEAF_RESOURCES`](/operate/configuration/). An agent type that then
exchanges **its own token, under the same key, for that one resource alone**
gets a token without `cnf`, and `token_type` is `Bearer`:

```text
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<the agent's own token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
resource=https://mcp.example.com/notes
```

The request still needs its proof. Every other token stays bound: one for the
listed resource and a second audience, one for a resource that is not listed, and
one made from another client's token.

:::caution[A copy of such a token works]
A bearer token of an agent is protected by its lifetime and its single audience
alone. Whoever gets a copy can call that one resource, with the scopes of the
token, until it expires. It cannot be exchanged for another token. Ask for it when
you need it, with the fewest `scope` values that do, and keep it out of logs.

It lives as long as any other access token of the agent, and never longer than the
token it was made from: 5 minutes at most, 15 for a client in `development`. The
operator can make that
[shorter for the resource](#how-long-a-token-of-a-tree-lives).
:::

For the operator: list a resource only when it takes a bearer token and refuses a
bound one that comes without a proof. Do not list one that takes bound tokens alone
(`dpop: 'required'`): it refuses the bearer token. Write the resource exactly as
the token's `aud` has it, a slash at the end included. The server does not start with a value
that is no absolute URI, has a fragment, or is the audience of one of QAuth's APIs
(`urn:qauth:aud:`). A token for a client's `client_id`, or for a URL of QAuth
itself such as its userinfo endpoint, stays bound though you list it.

A resource that has never heard of DPoP, such as a database, reads a bound token as
a bearer token and needs no entry. **The key protects nothing there**: a copy of
the token works until it expires, as a listed resource's does. Give such a resource
only a token that is for it alone.

### How long a token of a tree lives

With the Authority Tree on, every access token that carries `tree_id` lives at most
**300 seconds**, or 900 for a client in `development`: the one of the approval, of a
refresh and of an exchange alike. It is shorter still where one of these is:

- the lifetime the operator gave [the realm or the client](/operate/clients/#token-lifetimes);
- for an exchange, what its subject token has left;
- the **revocation window** of a resource in its `aud`. An operator can promise a
  resource that a revocation works there within 10 to 900 seconds
  ([`AGENT_RESOURCE_REVOCATION_WINDOWS`](/operate/configuration/)). With several such
  resources in one `aud`, the shortest window counts.

Read `expires_in` and never assume a number. Get the next token before this one
expires: refresh your own, and
[sign for the agents you started](#start-another-agent) again, since none of them
outlives the token it came from. An agent whose approval gave no refresh token stops
when its first token expires, and asks the person again.

A token that names a resource with a window lives that short **as a whole**, also for
the agents and the other resources in its `aud`, and so does every token made from it.
If you need such a resource only now and then, name your other resources with
`resource` in the approval, and ask for this one in an approval of its own.

**How long a revocation takes** depends on how the resource checks the token:

| The resource                                                     | A revoked token works there                                                  |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| verifies the token itself                                        | until it expires: at most the lifetime above                                 |
| [introspects it](/operate/token-checks/#the-introspection-cache) | for as long as the resource keeps the answer: at most 60 seconds by our rule |

A token is revoked by itself,
[with the agent that started yours](#end-an-agent-and-everything-it-started), or with the
whole tree, which ends
[when the approval it grew from does](#when-the-approval-ends): the person withdraws the
consent, for example, or the refresh token is revoked.

### Say what the agent is going to do

While the Authority Tree is on, an agent type can say in its authorization
request what it asks to do and where, in `authorization_details` (RFC 9396). The
person sees it on the consent screen, and the tokens of the grant carry it. No
other client may send it.

The value is a JSON array of 1 to 8 objects, in at most 4096 bytes before it is
URL-encoded:

```json
[
  {
    "type": "https://schemas.qauth.dev/agent-task/v1-rc.0",
    "purpose": "Open the release PR",
    "task": "pr-open",
    "locations": ["https://git.example.com/acme/widgets"],
    "actions": ["contents:read", "pull_requests:write"],
    "session_ref": "widgets-7"
  }
]
```

| Member        | What it says                                                                   | Limits                                                                           |
| ------------- | ------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| `type`        | The one type QAuth takes.                                                      | Required, exactly as above.                                                      |
| `actions`     | What the agent asks to do. Each holds at every one of the object's locations.  | 1 to 32 different strings of 1 to 128 printable ASCII characters without spaces. |
| `locations`   | Where it asks to do it.                                                        | 1 to 32 different strings of 1 to 512 printable ASCII characters without spaces. |
| `purpose`     | What it is for, in the agent's words.                                          | 1 to 200 bytes of printable text in Unicode NFC.                                 |
| `task`        | A short label of the task.                                                     | 1 to 64 lower-case letters, digits and hyphens, no hyphen first.                 |
| `session_ref` | Your program's own id of its session, so that the person knows which one asks. | 1 to 128 printable ASCII characters. In no token.                                |

- `actions` and `locations` come together or not at all. An object with one of
  them is refused, and so is one with nothing but its `type`.
- Every object of a request has the same `purpose` and the same `task`, and at
  most one value of `session_ref`. Use a second object for other actions at other
  places.
- QAuth changes no string. A `purpose` in another Unicode form than NFC, with a
  line break, an invisible character (an emoji's variation selector and joiner
  are two) or more than four combining marks in a row, is refused and not
  repaired.
- **`purpose`, `task` and `session_ref` are words for people.** QAuth shows them
  in a box that says the app wrote them, and decides nothing by them. Do the same
  where you read them, and write no secret in them: the server logs `purpose` and
  `task`.

Everything else is refused at your `redirect_uri` with
`error=invalid_authorization_details`, before the person signs in, and
`error_description` names the object and the member that is wrong. That holds
for another `type`, a member QAuth does not know, and a client that is no agent
type.

**Your agent may ask only for what the operator
[registered its type for](/operate/clients/#what-an-agent-type-may-ever-hold)**, and
for no right at all before they did. A request for more is refused the same way,
with one difference: `error_description` does not say which action or place was too
much. Ask the operator, who can read it in the event of the refusal. They can take a
right away while the person is reading the consent screen. Then the answer is this
error and no code. A request that [names an agent of the person's own](#name-the-persons-own-agent)
asks within the root ceiling of that agent too.

The token response has `authorization_details` with what the person approved,
and so have the access token and the answer of introspection, each without
`session_ref`. A refresh returns the same again. Do not send the parameter with a
code or a refresh token: it is refused with `invalid_request`. A token exchange
takes it, and gives a token whose `authorization_details` are what you name there
([how](#name-what-each-new-token-may-do)).

**Every resource server that gets the token reads all of it**, the locations at
the others included. When one of them must not learn of another, exchange the
token for one that is for that server alone, and name only what it needs.

Discovery lists the type in `authorization_details_types_supported` while the
server takes it. A server with the switch off ignores the parameter: look for
the member before you rely on it.

### Name the person's own agent

A person keeps agents of their own in their account, each with a handle, a name and a
root ceiling ([account API](/integrate/api-reference/#get-accountv1-rc1agents)). Your
agent type is a program; such an agent is who the program works as. While the Authority
Tree is on, your agent type may name one in its authorization request, in `agent_id`, by
its handle or by its `id`:

```http
GET /oauth/authorize?response_type=code&client_id=lead&scope=read:notes&agent_id=release-bot&…
```

The consent screen then says "Release bot, owned by you", with the agent's handle and
its picture. Once the person allows it, every token of the grant is that agent's: the
first one, each refresh, and those of every agent yours starts. Introspection names it:

```json
"qauth_delegation": {
  "agent": { "id": "0199…", "handle": "release-bot" },
  "node_id": "c2b0…",
  "depth": 0,
  "revoked": false,
  "chain": []
}
```

- **The token itself does not name it.** Its `act` still names your `client_id`. A
  resource server that wants to know the agent asks introspection.
- **Only its owner can give it access**, with a
  [verified account](#an-agents-owner-is-a-verified-account), and only while it is active.
- **Ask only for scopes of its root ceiling.** One scope more refuses the whole request.
  An agent without a scope in its root ceiling can be given no access at all.
- **Ask only for rights of its root ceiling too**, where you send
  [`authorization_details`](#say-what-the-agent-is-going-to-do) with it. The ceiling has
  `actions` and `locations` for each credential adapter, compared as they are. Your agent
  type's own registration holds as well, and neither adds to the other: one adapter must
  hold all of an object in both. An agent without rights in its root ceiling can still be
  named by a request that asks for none.
- **The person is asked each time**, whatever they remembered for your client before. So
  `prompt=none` never gives a code, and says nothing of the agent.
- Leave `agent_id` out and nothing changes: introspection then has no `agent`.

| What happened                                                                                                                                                                                           | What you get                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `agent_id` is neither a handle nor an id, is sent twice, or comes from a client that is no agent type.                                                                                                  | `invalid_request` at your `redirect_uri`, before the person signs in.                                                                               |
| The realm has no such agent, it is not this person's, it is not active, or the person's account is not verified.                                                                                        | `invalid_request` after the sign-in. You are not told which of them it is; the operator finds it in the event.                                      |
| A requested scope is not in the agent's root ceiling.                                                                                                                                                   | `invalid_scope` after the sign-in.                                                                                                                  |
| A right in `authorization_details` is not in the agent's root ceiling for an adapter that your type is registered for it with.                                                                          | `invalid_authorization_details` after the sign-in. You are not told which right it was; the operator finds it in the event.                         |
| While the person was reading, they deactivated the agent, took a requested scope or right out of its root ceiling, or changed the handle you sent.                                                      | The same error as above, and no code.                                                                                                               |
| While the person was reading, the agent got another name or picture, its handle became another agent's, or its root ceiling now holds a right for other adapters.                                       | Nothing at once: the person is asked again on a new screen, and a code comes once they allow that one.                                              |
| After the person allowed it and before you redeemed the code, they deactivated the agent or took a granted scope or right out of its root ceiling, or the operator took the right from your agent type. | `invalid_grant`, `invalid_scope` for a scope or `invalid_authorization_details` for a right, from the token endpoint. The code is spent: ask again. |
| After the person allowed it and before you redeemed the code, they or an admin ended every session of the agent.                                                                                        | `invalid_grant` from the token endpoint: the code is spent with the sessions. Ask again.                                                            |
| After you redeemed the code, they lowered or raised the root ceiling.                                                                                                                                   | Nothing changes for this grant: its tokens keep what the person allowed.                                                                            |

### What the person sees of your agent

The person allows a tree of agents and not one token. So while the Authority Tree
is on, the consent screen of an agent shows all that the tree may ever do:

- [the agent of their own](#name-the-persons-own-agent) that it is for, when your
  request names one;
- how long it may keep working, with the date where the realm sets
  `sso_max_lifespan`. Without "Remember this decision" it gets no refresh token, and
  its work ends with the first access token;
- how deep it may pass the access on: agents may start one another up to 4 levels
  below it, each with no more than it has;
- [the agents it may start](#the-agents-an-agent-may-start), by `client_id` and name;
- every action and every place it asks for, under the credential adapters that
  the operator registered its type for them with and, for an agent of the person's own,
  that its root ceiling has them for;
- its own words, in a box of their own.

**Show a code in your session, and send it along.** A person who has several agents
open cannot tell from the page which one asks. Make a short code for each
authorization request, show it in the session that asks, and send it as
`qauth_binding_code`: 1 to 8 characters of `A-Z` and `0-9`. The consent screen shows
it large and asks the person to compare the two. The code proves nothing, since any
program can show one, and no rule reads it: it is in no token and no event. Leave
it out and the screen shows none.

Three requests come back without a code:

| What happened                                                                                                                                                                                                                             | What you get                                                                                         |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `qauth_binding_code` is in another form, is sent twice, or comes from a client that is no agent type.                                                                                                                                     | `invalid_request` at your `redirect_uri`, before the person signs in.                                |
| The consent screen cannot show all of it, such as more than 20 values of the token's `aud`, the agents it may start and itself among them. It is never shown in part.                                                                     | `invalid_target`, or `invalid_scope` for the scopes, at your `redirect_uri`, before anyone signs in. |
| While the person was reading, the operator changed which agents it may start, which adapter gives it a right, or where its tokens work. The answer grants nothing, and the person is asked again on a new screen that shows the new tree. | Nothing at once: a code once they allow the new screen. A right taken away is refused as said above. |

For a client that no operator provisioned, such as one that registered itself, the two
errors are on a page of QAuth and not at the `redirect_uri`.

---

## 2. Token Exchange (RFC 8693) — on-behalf-of delegation

> On-behalf-of delegation is an MCP auth **extension**
> ([ext-auth](https://github.com/modelcontextprotocol/ext-auth)), not core MCP —
> QAuth provides it as a value-add.

An agent exchanges a user's access token (`subject_token`) for a **delegated**
access token whose `sub` remains the user and whose `act` (actor) claim
identifies the agent. Chained delegation nests `act` (RFC 8693 §4.1).

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -u "AGENT_CLIENT_ID:AGENT_CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=USERS_ACCESS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d 'scope=read:docs' | jq
```

Response — `issued_token_type` is required by RFC 8693 §2.2.1:

```jsonc
{
  "access_token": "eyJ…", // sub = user, act = { "sub": "AGENT_CLIENT_ID" }
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "read:docs",
}
```

### Request parameters

| Parameter               | Required | Notes                                                                                                                                                                                                   |
| ----------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `grant_type`            | yes      | Exactly `urn:ietf:params:oauth:grant-type:token-exchange`.                                                                                                                                              |
| `subject_token`         | yes      | The user's QAuth-issued access token (the party being acted for).                                                                                                                                       |
| `subject_token_type`    | yes      | Must be `urn:ietf:params:oauth:token-type:access_token`. Any other type → `invalid_request`.                                                                                                            |
| `actor_token`           | no       | The acting party's token. When present, `actor_token_type` is **required** (RFC 8693 §2.1). It never sets the actor. With the Authority Tree on, one that has an `act` of its own is `invalid_request`. |
| `actor_token_type`      | cond.    | Required iff `actor_token` is sent; must be the access-token type, else `invalid_request`.                                                                                                              |
| `requested_token_type`  | no       | If present, must be the access-token type; anything else → `invalid_request`.                                                                                                                           |
| `scope`                 | no       | Space-separated; a **subset** of the subject token's scope. Omit to ask for the full set.                                                                                                               |
| `resource` / `audience` | no       | RFC 8707 / RFC 8693 targets; must fall **within** the subject token's `aud`. Omit to inherit.                                                                                                           |
| `authorization_details` | no       | RFC 9396, from an agent type while the Authority Tree is on: what the new token may do of what its own may ([how](#name-what-each-new-token-may-do)). Omit it, and the token has none.                  |

### Ask for less than the subject token holds

A user's token often holds scopes the agent has no use for. The agent then sends
`scope` with the ones it wants, as the request above does. Without `scope` it
asks for every scope of the subject token.

This matters once the operator turns the Authority Tree on
(`AUTHORITY_TREE_ENABLED`, off by default). The delegated token may then hold
only scopes the agent is registered for. One scope outside them refuses the
whole exchange with `invalid_scope`; QAuth does not drop it. A scope that a
[registered resource](/integrate/oauth-flow/#scopes-of-a-registered-resource)
defines counts by that resource instead: the token must be for the resource, and
the resource open to the agent. An agent registered with no scopes can still
exchange a token that has none.

With the switch off, the agent gets the scopes it asks for, except two kinds,
which QAuth leaves out of the token: a scope of QAuth's own APIs that the agent
is not registered for, and one that the realm's scope catalog closes to it.

### The `act` claim shape

The delegated access token carries an RFC 8693 §4.1 `act` claim. The current
actor (the authenticated agent's own `client_id`) is the outermost `act`; any
pre-existing delegation chain on the subject token nests beneath it:

```jsonc
{
  "sub": "<user-id>", // the delegated token's subject stays the USER
  "act": {
    "sub": "AGENT_CLIENT_ID", // the agent acting now
    "act": { "sub": "UPSTREAM_AGENT_ID" }, // a prior actor, if re-exchanged
  },
}
```

The `act.sub` is always the **authenticated agent's** `client_id` — never a
value self-declared in an `actor_token`. Access tokens also carry a
`token_use: "access"` marker.

**With the Authority Tree on** (`AUTHORITY_TREE_ENABLED`, off by default), `act`
says which agents a token came through since the person approved one. Three things
differ:

- **The first token names its own agent.** So do the access token of the
  authorization code and each refresh of it, not only an exchanged one.
- **Each actor says more**: the issuer its `sub` belongs to, and that it is an AI
  agent.
- **Only another agent adds an actor.** When an agent exchanges its own token, or
  starts another agent of its own type, `act` stays exactly as it was.

Here `lead` was approved by the person and started `reviewer`:

```jsonc
{
  "client_id": "reviewer",
  "act": {
    "iss": "https://auth.example.com", // the realm's issuer
    "sub": "reviewer", // the agent acting now
    "sub_profile": "ai_agent",
    "act": {
      "iss": "https://auth.example.com",
      "sub": "lead", // the agent the person approved
      "sub_profile": "ai_agent",
    },
  },
}
```

| Token                                      | `act` names                        |
| ------------------------------------------ | ---------------------------------- |
| `lead`'s, from the approval or a refresh   | `lead`                             |
| `lead`'s, which it narrowed                | `lead`, unchanged                  |
| of another `lead` that it started          | `lead`, unchanged                  |
| of a `reviewer` that it started            | `reviewer`, then `lead`            |
| the same `reviewer`'s, narrowed for an API | `reviewer`, then `lead`, unchanged |

- **Use the chain for audit and display.** Decide access by `scope`, `aud` and `sub`,
  and look at the newest actor alone if you look at one. RFC 8693 §4.1 forbids a
  decision by an earlier one.
- **`sub_profile` may hold several values**, separated by spaces. Look for `ai_agent`
  among them, and ignore a member you do not know.
- **An actor may have its `sub` alone.** One from a token that was issued before the
  switch was turned on is copied as it was, and is gone when that token's lifetime is
  over.
- **A resource server that refuses every `act` refuses these agents**, the one the
  person approved among them: see
  [`allowDelegation`](/sdks/resource-guard/#delegated-tokens). QAuth's own APIs refuse
  them all too, by their [`tree_id`](#the-tree_id-claim).

### The `tree_id` claim

A server with the Authority Tree on
([ADR-014](/reference/records/adr/014-agent-authority-tree/),
`AUTHORITY_TREE_ENABLED`, off by default) adds `tree_id` to an agent's access
tokens: a UUID that names one approval of the agent by a person. The access
token of the authorization code carries it, and so does every token that a
refresh or an exchange makes of it, whichever agent holds that one. Two
approvals have two values.

An exchanged token has a `tree_id` even when its subject token has none, such as
the token of an ordinary app: each such exchange starts a tree of its own. No
other token carries the claim: not the ID token, an ID-JAG, or a token of the
`client_credentials`, JWT-bearer or device grant.

Once a tree has ended, it gives no more tokens: a refresh in it is refused with
`invalid_grant`, and an exchange of one of its tokens with `invalid_request`.
The agent then asks the person again. An agent ends its tree, or a part of it, by
[revoking a token](#end-an-agent-and-everything-it-started).

A resource server that introspects such a token learns the tree, and the tokens
and agents it came through
([Token checks](/operate/token-checks/#what-the-answer-says-of-an-agents-token)).

Use it to tell which tokens come of one approval, in a log for example. It is
public and proves nothing: decide access by `sub`, `scope` and `aud`. It is not
`sid`, which names a browser session.

QAuth's own APIs for managing things refuse a token that carries it with `401`: the
account API, the developer API with its older `/api/*` paths, and the admin API. An
agent changes nothing of the account, the clients or the realm it acts for,
whatever scopes its token holds.

### The agents an agent may start

With the Authority Tree on, an operator may list the agent types that an agent
type starts
([`spawn_allowlist`](/operate/clients/#which-agents-an-agent-type-may-start)). The
token of its authorization code then names the agent itself and each of those in
`aud`, after the resources it is for:

```jsonc
{
  "client_id": "lead",
  "aud": ["https://api.example.com/notes", "lead", "reviewer", "tester"],
  "tree_id": "6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b",
}
```

Of the other agents, only `reviewer` and `tester` may exchange it. The person saw
these values on the consent screen. An exchange adds none. When the agent
[narrows its own token](#narrow-your-own-token), the new one has the same `aud`, or
the values that `resource` and `audience` name.

**An agent that is started gets fewer.** Its token names the resources, itself and,
of the other agents, only those on its own list. A `reviewer` whose list is empty gets
`["https://api.example.com/notes", "reviewer"]` from the token above. So an agent that
is to be started further down has to be on the list of every agent on the way to it.

The token is bound to the key of the agent that got it, and each of the others has a
key of its own. So the agent signs for the one it starts:
[Start another agent](#start-another-agent).

**Do not send this token to a resource server.** It is for the agents, and a
resource server that introspects it is answered `{ "active": false }`, since not
every `aud` value is its own. Exchange it for one that names the resource alone, and
send that ([how](#narrow-your-own-token)).

A refresh gives a token with the same `aud`, without an agent the operator took off
the list since. All of this holds for that token too.

An agent type with a list cannot get a token by approval for a resource with
[a signing algorithm of its own](/integrate/oauth-flow/#access-tokens-for-a-resource-server-that-verifies-rsa-only).
No one token can be for that resource and for the agents, so the exchange of the code
is refused with `invalid_target`. An agent type without a list gets the `aud` it
always had.

### Narrow your own token

An agent **narrows** a token when it exchanges its own token under the key that the
token is bound to. It asks for less, one resource or fewer scopes, and needs nobody's
word for that:

```bash
# PROOF is a DPoP proof under the token's key, with the server's nonce.
curl -s -X POST https://auth.example.com/oauth/token \
  -H "DPoP: PROOF" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=THE_AGENTS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d resource=https://api.example.com/notes \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=ASSERTION
```

Where your token has `authorization_details`, name what the new one may do too, or it
has none ([how](#name-what-each-new-token-may-do)).

The narrowed token stays with the same agent: the same key, the same place in the tree
and the same `act`. To **start** another agent is a different thing, and takes
[that agent's own key and your signature](#start-another-agent):

|                               | Narrow                                    | Start another agent                                              |
| ----------------------------- | ----------------------------------------- | ---------------------------------------------------------------- |
| Who asks, and under which key | the same agent, under the token's own key | another process, of your type or another, under a new key        |
| What it takes                 | nothing more                              | a spawn assertion, and your type's list must name the other type |
| Its `authorization_details`   | what the request names there, or none     | what your assertion names there, or none                         |
| The place in the tree         | the same                                  | a new one, one deeper                                            |
| `act`                         | unchanged                                 | one actor more, or unchanged for an agent of your own type       |
| The bound                     | 8 in a row                                | 4 deep, and 4 actors                                             |

**Narrow the token you keep, not the one you narrowed.** Each narrow is made from a
token, and a token made by eight narrows in a row gives no ninth: `invalid_request`. An
agent that narrows the token it was started, renewed or refreshed with never gets there,
however often it does.

A token for one resource alone does not name you in `aud`. So it cannot be exchanged
again, neither narrowed nor used to start an agent.

An agent that holds its token under no key cannot narrow it in this sense. Each of its
exchanges counts as a new place in the tree, one deeper, though `act` stays as it is.

### Start another agent

With the Authority Tree on, one agent starts another by signing a **spawn
assertion**: a short JWT that says which agent type it starts, under which DPoP key,
and the most that one may have. The agent that is started sends it with the exchange.
Without it, a token that is bound to one key is never exchanged to another, so a
copied token starts nobody.

1. Make a new DPoP key for the agent you start. Keep it where its model cannot read it.
2. Sign the spawn assertion **with the key your own token is bound to**:

```jsonc
// The header. `jwk` is the public half of the key that signs.
{ "typ": "spawn-assertion+jwt", "alg": "ES256", "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } }
{
  "iss": "lead", // the client_id of your token
  "sub": "reviewer", // the client_id of the agent you start
  "aud": "https://auth.example.com", // the issuer, and nothing else
  "iat": 1798761600,
  "exp": 1798761660, // 60 seconds at most
  "jti": "5f2b9c1e-7d3a-4e6f-8b1c-2a4d6e8f0b3c", // each is used once
  "ath": "…", // the base64url SHA-256 of your token
  "cnf": { "jkt": "…" }, // the thumbprint (RFC 7638) of the new agent's key
  "scope": "read:notes", // the most it may have; "" is nothing
  "resource": "https://api.example.com/notes", // optional, and so is "audience"
  "authorization_details": [
    // what it is for and what it may do, a part of your own; without it, nothing
    {
      "type": "https://schemas.qauth.dev/agent-task/v1-rc.0",
      "purpose": "Review the release PR",
      "locations": ["https://git.example.com/acme/widgets"],
      "actions": ["contents:read"],
    },
  ],
}
```

3. The new agent type sends the exchange, with its own client assertion and a DPoP
   proof under its new key:

```bash
# PROOF is a DPoP proof under the new agent's key, with the server's nonce.
curl -s -X POST https://auth.example.com/oauth/token \
  -H "DPoP: PROOF" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=THE_STARTING_AGENTS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d spawn_assertion=SPAWN_ASSERTION \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=THE_NEW_AGENTS_CLIENT_ASSERTION
```

The new agent gets a token of its own: `client_id` and `cnf.jkt` are its own, the
`tree_id` is yours, and it expires no later than your token does. It gets no refresh
token. What it may have is in both your token and your assertion:

- A request without `scope` gets the scope of the assertion, and one that asks for
  more is `invalid_scope`.
- When the assertion names a `resource` or an `audience`, the same holds for those,
  with `invalid_target`. When neither it nor the request names one, the token is for
  what yours is for, without the agents that the new one may not start.
- An agent that the request or the assertion names in `audience` must be on the new
  agent's own list, or be its own type. Otherwise it is `invalid_target`.
- Its `authorization_details` are those of the assertion, and it has none when the
  assertion names none ([the rules](#name-what-each-new-token-may-do)).

Its `act` names the new agent before those of your token, or is yours unchanged when it
is an agent of your own type ([the shape](#the-act-claim-shape)).

**Renew it the same way.** Before its token expires, sign a new assertion for the same
key under your current token. The token it gets belongs to the same node of the tree.
Once the last token of a node has expired, or the node was revoked, its key gets none
again: start the agent with a new key.

Sign only the claims above. Any other claim refuses the assertion, so that no bound you
set is passed over in silence.

| Answer                          | When                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `invalid_request`               | The assertion does not hold, was used before, or comes with an `actor_token` or the parameter `authorization_details`, under your own key or with a token that is bound to no key. Your tree has ended, is four agents deep already, or has as many live nodes as the operator allows. The new agent would be the fifth actor in `act`. Or the key belongs to another client, to the child of another agent, or to a node that is over. |
| `actor_unauthorized`            | The operator does not let your agent type start that one ([`spawn_allowlist`](/operate/clients/#which-agents-an-agent-type-may-start)). A type starts its own type only when its list names itself.                                                                                                                                                                                                                                     |
| `invalid_scope`                 | The request asks for a scope that the assertion, your token or the registration of the new agent does not have.                                                                                                                                                                                                                                                                                                                         |
| `invalid_target`                | The request asks for a `resource` or an `audience` that the assertion or your token does not have, or one of the two names an agent that the new one may not start.                                                                                                                                                                                                                                                                     |
| `invalid_authorization_details` | The assertion names a right that no one object of your token holds, or that the type of the new agent is not registered for, or something its [`authorization_details`](#name-what-each-new-token-may-do) may not have.                                                                                                                                                                                                                 |
| `503 temporarily_unavailable`   | The server cannot tell now whether the assertion was used before. Nothing was issued. Send the same assertion again after `Retry-After`, while it lives.                                                                                                                                                                                                                                                                                |

When several apply, the answer is the first of them in this order, but for an assertion
that was used before: that is told only when nothing else is wrong. `invalid_request`
does not say which check failed: the operator reads it in the `reason` of the event
`token.request_failed`, such as `spawn_assertion_ath`. A request that is refused has
not used the assertion up, unless it was refused as used.

With the Authority Tree off, `spawn_assertion` is ignored.

### Name what each new token may do

While the Authority Tree is on, a token from an exchange has `authorization_details`
only where the exchange names them. **Each time you narrow your token, and each time you
start an agent, name the rights the new token needs. Leave them out, and it has no
`authorization_details`**, whatever yours has. It is no token without power: it still has
its `scope` and its `aud`, and a resource server that decides by those alone takes it
([what one checks](/operate/token-checks/#what-the-answer-says-of-an-agents-token)). To
give less, ask for fewer scopes too. QAuth cannot tell which `locations` belong to which `aud`, so it
does not choose for you, and a resource server learns no more than you named for it.

Where you name them depends on whose token it is:

- **For a narrower token of your own**, in the parameter `authorization_details` of the
  exchange, as in an authorization request.
- **For an agent you start or renew**, in the claim `authorization_details` of the
  assertion you sign: a JSON array there, and not a string. The agent that is started
  asks for nothing itself: the parameter beside an assertion is `invalid_request`.

```bash
# PROOF is a DPoP proof under the token's key, with the server's nonce.
curl -s -X POST https://auth.example.com/oauth/token \
  -H "DPoP: PROOF" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=THE_AGENTS_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d resource=https://api.example.com/notes \
  --data-urlencode 'authorization_details=[{
    "type": "https://schemas.qauth.dev/agent-task/v1-rc.0",
    "locations": ["https://git.example.com/acme/widgets"],
    "actions": ["contents:read"]
  }]' \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=ASSERTION
```

The members and their limits are [those of the authorization
request](#say-what-the-agent-is-going-to-do), without `session_ref`. Beside them:

- **One object of your token holds all of an object you name**: every one of its
  `locations` and every one of its `actions`. Two are never put together. With one object
  that reads at A and one that writes at B, you cannot name one that writes at A.
- **Every string is compared as it is.** Another case, a slash at the end or a
  percent-encoded letter makes it another place, which your token does not hold.
- **The operator [registered](/operate/clients/#what-an-agent-type-may-ever-hold) the
  type that gets the token for it**, at the time of the exchange. An agent you start may
  so be refused a right that you have. When the operator takes a right away from a type, a
  token of it that has the right keeps it until it expires, and its next narrower token or
  renewal that names the right is refused.
- **`purpose` and `task` are the new token's own.** Say what you start the agent for. An
  object may hold them alone, when your token has at least one object.
- **QAuth writes `caused_by`**, the `jti` of the token that started the agent, on each of
  its objects. A narrower token keeps the one it had, and a tree's first token has none.
  An exchange that sends the member is refused.
- A token without `authorization_details`, or without a `tree_id`, has nothing to name a
  part of.

The answer has `authorization_details` as the new token does, and introspection says the
same. Everything else is refused with `invalid_authorization_details`: no token is issued,
and an assertion is not used up. `error_description` names a member that is wrong, and
says whether your token or the registration of the agent type does not hold what you
named, without saying which right it was. The event `token.request_failed` has the reason:
`authorization_details_invalid`, `authorization_details_exceed_subject_token`,
`outside_registered_rights`, `authorization_details_not_agent_type` for an agent without a
`max_agent_mode`, or `authorization_details_not_narrow` for one that names rights of
another agent's token without an assertion of that one.

### End an agent and everything it started

With the Authority Tree on, revoking an access token of a tree at
[`/oauth/revoke`](/integrate/oauth-flow/#token-revocation-rfc-7009) ends its
**node**: every token that was got under the same key in this tree, before and after a
renewal, and every agent below it. Their tokens are inactive at introspection at
once, and nothing is exchanged or renewed from them again. The rest of the tree goes
on.

| You revoke                                                                     | What ends                                                           |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------- |
| an access token of an agent that was started                                   | that agent, and every agent it started, and theirs                  |
| an access token of the agent the person approved, its first or a refreshed one | the whole tree, its refresh token with it: the person approves anew |
| the refresh token of that agent, or one it used before                         | the same                                                            |

**Do not revoke a token you narrowed to tidy up.** A token that an agent exchanges
for itself under its own key, such as one for a single resource, is another token of
the same node. To revoke it is to end yourself, with everything you started, and in
the agent the person approved that is the whole tree. Let such a token expire: it
never outlives the one it was made from. A token that was exchanged with no key is a
node by itself, and ends alone with what was made from it.

**The person ends it too**, whenever they want and with no word to the agent: through
the [account API](/integrate/api-reference/#get-accountv1-rc1agent-sessions) they see every
session that acts for them and end one, or a part of it, or all of them at once, after which a code
or a device code you got before is refused too. They also end every session of
[an agent of their own](#name-the-persons-own-agent) at once, or
[deactivate it](/integrate/api-reference/#post-accountv1-rc1agentsagentiddeactivate), and an
admin of the realm can do the first. Expect an `invalid_grant` at a refresh, or an
`invalid_request` at an exchange, at any time, and do not start over without the person.

At `/oauth/revoke`, only the client a token was issued to revokes it. The program that
started an agent does not hold that one's token, so it
[ends the agent by its name](#end-an-agent-by-its-name) instead. A public client proves nothing by its `client_id`, so whoever holds one of its access
tokens, such as a server it calls, can end its tree. An agent that an operator gave a
mode always authenticates.

**To end a whole tree, revoke its refresh token.** That works however long ago your
access token expired. An agent whose approval gave no refresh token revokes an access
token instead, and only one that has not expired: an expired one ends nothing and is
answered `200` too, as RFC 7009 has it.

**Only `200` says that it is done.** A `503` `temporarily_unavailable` or a `500` may
come before anything has ended, or after all of it has and only QAuth's cache could not
be told. Send the request again until it is answered `200`, after `Retry-After` where
there is one, and with a new client assertion each time if you authenticate by one.

For an access token that `200` counts only if the token had not expired when you sent the
request. If it expires while you try, nothing may have ended: revoke the refresh token,
or refresh and revoke the new one. When the refresh is refused with `invalid_grant`, the
tree cannot be renewed: it has ended already, or it ends with the last of its access
tokens.

What an ended token still reaches:

- A resource server that verifies tokens itself takes one until it expires, as
  [always](/operate/token-checks/).
- QAuth's own endpoints, such as userinfo, ask the cache. Where the answer was `503`,
  they take one until the cache is repaired, which QAuth does by itself, or until it
  expires.
- An ID-JAG that was handed to another authorization server works there until it
  expires, and so does what that server gave for it.

#### When the approval ends

A tree grew from one approval of a person, and the refresh token is what that approval
left. **Whatever revokes the refresh token ends the whole tree with it**, at the same moment
and as above: every agent's tokens are inactive at introspection, and nothing is made from
them again. Besides you, this ends it:

- in the account console the person withdraws the consent, or says of the sign-in they
  approved you in that it was not them;
- the person changes or resets the password or the sign-in address, or removes the linked
  account or wallet they had signed in with. Removing a passkey or an authenticator app
  does it only in the first days after it was added, seven unless
  [`NEW_FACTOR_WINDOW_DAYS`](/operate/configuration/) says otherwise. After that the person
  withdraws the consent to end an agent;
- an admin takes your access away, disables the account or signs it out, signs the whole
  realm out, retires a signing key in an emergency, or suspends the client;
- a refresh token that was used already, or the authorization code, is sent a second time,
  but for the [repeat of a refresh whose answer was lost](#when-the-answer-of-a-refresh-is-lost);
- you refresh after the sign-in has reached the realm's longest lifetime.

**The person's own sign-out does not end it.** You go on when they end the session they
approved you in, or sign out everywhere. They end you by withdrawing the consent, or by
[ending your session](/integrate/api-reference/#post-accountv1-rc1agent-sessionstreeidrevoke)
or [every agent's](/integrate/api-reference/#post-accountv1-rc1agent-sessionsrevoke-all).
Two things still end when they sign out: a refresh token that belongs to no tree, and the
tree of a client whose metadata document no longer says `is_agent`, as QAuth last read it.
Your authorization code ends too, when you have not redeemed it yet.

A refresh ends nothing: you have the new refresh token by then. So store it before you
use it, and send the old one again only when no answer came. An approval that gave no refresh token has
nothing that could end before its tokens do. Its tree is over when they expire, or when
you revoke one.

#### When an operator takes something from your client

An agent also ends, with everything it started, for what happens to its own client, in
whoever's tree it is: when the client is deleted or suspended, and when its agent mode is
lowered below an `agent:` scope the agent holds. The whole tree ends where that agent is the
one the person approved, and when the person's account is deleted. Nothing tells you but the
next answer: a refused exchange or refresh, or `{ "active": false }`.
[What ends the nodes of a client](/operate/clients/#what-ends-the-nodes-of-a-client) has the
operator's side.

### End an agent by its name

When the process of an agent is gone, end its rights at once. With the Authority Tree
on, an agent ends itself, or any agent below it, by the `jti` of a token of that one, and
the agent the person approved ends the whole tree by its `tree_id`. Keep the `jti` of the
newest token each agent got. An older one names it as well, but not for ever: QAuth
forgets a token some time after it expired (`AGENT_LEDGER_RETENTION_DAYS`).

```http
POST /agent/v1-rc.0/tokens/0199f9a0-11aa-4b22-8c33-4d44e55f6601/revoke HTTP/1.1
Host: auth.example.com
Authorization: DPoP <an access token of the agent that asks>
DPoP: <a proof for this method and URL, with the hash of that token in ath>
Content-Type: application/x-www-form-urlencoded

client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=<a new client assertion of the type of the agent that asks>
```

`POST /agent/v1-rc.0/sessions/{tree_id}/revoke` takes the same request for the whole tree.

A `jti` and a `tree_id` are no secrets, and a `client_id` names a type that many machines
share. So each request carries all three of these:

- a [client assertion](#an-agent-type-while-the-authority-tree-is-on) of the agent's type,
  a new one each time. A client secret is refused;
- an access token of the agent that asks, which has not expired, with the scheme `DPoP`. A
  `Bearer` token is refused;
- a DPoP proof under the key of that token, a new one each time. It needs no nonce.

**`200` with an empty body says that you were let in, and not that something ended.** You
get it too for a `jti` that is unknown or malformed, or of an agent that is not below you:
the one that started you, one beside you, or one of another tree. Nothing ends then.

| The answer | What it means                                                                                                    |
| ---------- | ---------------------------------------------------------------------------------------------------------------- |
| `401`      | A proof is missing or wrong, your token has expired, or your own agent has ended. This request has ended nothing |
| `429`      | Too many calls. Nothing has ended: send the request again after `Retry-After`                                    |
| `503`      | Nothing has ended, or all of it has. Send the request again after `Retry-After`                                  |

Send each request again with a new assertion and a new proof, until it is answered `200`.
After a `503` to an agent that ends itself, a `401` can mean that it has ended. It does not
when your token has expired meanwhile (`access_token_expired`): ask with a newer one.

Each route takes 60 calls a minute from one address, and 30 from the agents of one type in
one tree. To end many agents, end the one they hang under: that is one call.

Others share both counts: every program at your address, and every agent of your type in
the tree. One of them that misbehaves can use them up, and then yours is answered `429`
too. If you cannot wait, revoke your own token at
[`/oauth/revoke`](#end-an-agent-and-everything-it-started), which has limits of its own: it
ends you with everything below you.

### See the key and the scopes of each token above yours

With the Authority Tree on, [introspection](/operate/token-checks/#what-the-answer-says-of-an-agents-token)
names the tokens that a token of a tree comes from, in `qauth_delegation.chain`. An agent
of the same tree that proves itself is told two more things of each: `jkt`, the thumbprint
of the DPoP key it was asked for with, and `scope`. A resource server never is, and nor is
your client by its assertion alone: a `client_id` names a type that many machines share.

Prove yourself as [when you end an agent by its name](#end-an-agent-by-its-name), in the
request you introspect with:

```http
POST /oauth/introspect HTTP/1.1
Host: auth.example.com
Authorization: DPoP <an access token of the agent that asks>
DPoP: <a proof for this method and URL, with the hash of that token in ath>
Content-Type: application/x-www-form-urlencoded

token=<the access token you ask about, which may be the same one>
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=<a new client assertion of the type of the agent that asks>
```

- **You may ask about the same tokens as before**: one that was issued to your type, or
  whose `aud` is all your client's. Any other is `{ "active": false }`.
- About a token of another tree, you are answered as your type is: without `jkt` and
  `scope`. That holds for a tree of the same person too.
- **Once an agent sends `Authorization: DPoP` or a `DPoP` header, both have to hold.** If
  one is missing or wrong, if your token has expired or your own agent has ended, the
  answer is `401` and says nothing of the token you asked about. Without both headers you
  are answered as your type. An agent without a mode is refused with `invalid_client`.
- A `503` says nothing of your token. Ask again after `Retry-After`, with a new assertion
  and a new proof.

`jkt` is absent for a token that was asked for with no key, and `scope` for one that has
none. Both are for audit and display, as the rest of the chain is.

### Security model (default-deny)

These guarantees hold even against an attacker who has captured a user's token
and knows a public agent `client_id`:

- **Agent-only.** The client must be classified as an agent
  (`isAgentClient(client)`, fail-closed) **and** be granted the token-exchange
  grant type. Otherwise → `unauthorized_client`.
- **Confidential clients only.** Token exchange requires confidential client
  authentication (`private_key_jwt`, `client_secret_basic` or
  `client_secret_post`; an agent type may be held to
  [the first alone](#an-agent-type-while-the-authority-tree-is-on)). A public agent
  (`token_endpoint_auth_method=none`) presents no secret and is rejected with
  `invalid_client`. This is a deliberate security floor (RFC 9700): on-behalf-of
  delegation must not be mintable by a client that proves only knowledge of a
  `client_id`.
- **Subject token must be bound to the agent.** The `subject_token` must verify
  as a QAuth-issued **access token** — EdDSA signature + `exp`, QAuth's own
  `iss`, and an access-token use marker (ID tokens and other JWTs are rejected
  with `invalid_request`) — **and** its `aud` must contain the requesting
  agent's `client_id`. Combined with the confidential-client requirement, this
  closes the unauthorized-delegation gap: a captured token alone is not enough.
  The subject user must also still exist and be enabled.
- **Scope and audience are narrowed, never widened.** A requested `scope` must
  be a subset of the subject token's scope (else `invalid_scope`); `resource` /
  `audience` must fall within the subject token's `aud` (else `invalid_target`).
- **`authorization_details` are narrowed, never widened, and never passed on unasked**
  while the Authority Tree is on: what an exchange names must be a part of one object of
  the subject token and within the rights the agent type is registered for (else
  `invalid_authorization_details`) ([above](#name-what-each-new-token-may-do)).
- **The agent's registered scopes are a ceiling** while the Authority Tree is on:
  a scope outside them refuses the exchange (`invalid_scope`), whatever the
  subject token holds ([above](#ask-for-less-than-the-subject-token-holds)).
- **Scope-mode cap still applies.** Any reserved `agent:*` scope that survives
  narrowing is additionally checked against the agent's server-side
  `max_agent_mode` (see §3), so a capped agent cannot launder a higher mode
  through delegation even when the subject token carried it. An over-cap scope
  **rejects the whole exchange** with `invalid_scope`; it is never silently
  reduced to the cap.
- **Lifetime never exceeds the subject token.** `expires_in` is clamped to
  `min(configured_lifespan, subject_token_remaining)`, so a delegated token can
  never outlast — or be re-exchanged to extend — the authority it derives from.
  While the Authority Tree is on, the configured lifespan is
  [the one of a tree](#how-long-a-token-of-a-tree-lives).
- **Bounded delegation depth.** Each re-exchange nests another `act`. The chain
  is capped at **4 actors**; a deeper request → `invalid_request`. While the
  Authority Tree is on, an agent's exchange of its own token nests none, and has the
  bounds of [its own](#narrow-your-own-token).
- **A bound token moves to another key only by its holder's word**, while the Authority
  Tree is on: the exchange carries a spawn assertion signed with the token's own key
  ([above](#start-another-agent)).
- **No refresh token** is issued — a delegated token is intentionally
  short-lived; the agent re-exchanges as needed.
- **Every exchange is recorded** as an event (success and failure), including
  the actor and delegation depth (see §5).

For copy-paste `curl` and the full error table, see the
[Token Exchange section of the OAuth 2.1 Flow guide](/integrate/oauth-flow/#token-exchange--agent-on-behalf-of-delegation-rfc-8693).

---

## 3. Scope modes (ReadOnly / Admin / Exec)

QAuth bounds what an agent can do with a small, opinionated capability taxonomy
layered over raw OAuth scopes, so operators get a coarse, legible control
instead of hand-curating scope strings.

### The taxonomy

| Mode     | Reserved scope   | Meaning                                          |
| -------- | ---------------- | ------------------------------------------------ |
| ReadOnly | `agent:readonly` | Read-only access                                 |
| Admin    | `agent:admin`    | Administrative; ranks above ReadOnly for the cap |
| Exec     | `agent:exec`     | Action-taking; the most privileged               |

Cap ordering — **which modes a client is allowed to request** — is **ReadOnly <
Admin < Exec**. A client whose maximum mode is `admin` may request
`agent:readonly` and/or `agent:admin`, but not `agent:exec`. The cap is a
**maximum**, not an exact match. This ordering is a provisioning ceiling only:
it says what a client may ask for, never that one granted scope stands in for
another.

The modes are plain OAuth scopes (`agent:*`), so the **existing** scope
machinery enforces them with no new claim system — the per-client allowlist and
`validateScopes` at the token endpoint, scope filtering at the authorize /
consent screens, and `@qauth-labs/resource-guard`'s resource-server scope checks. The
granted mode is therefore already visible to resource servers in the token's
`scope` set.

### The three modes are independent scopes, not a hierarchy

> **Corrected 2026-08-06.** This guide previously described `agent:admin` as
> "⊇ ReadOnly" and the ordering as "ReadOnly ⊂ Admin ⊂ Exec". **That reading is
> wrong at enforcement time**, and a client built on it will break.

The three reserved scopes are three ordinary, **independent** OAuth scopes. A
broader mode does **not** imply a narrower one:

- `@qauth-labs/resource-guard` matches scopes **exactly and case-sensitively** per
  RFC 6749 §3.3, with no hierarchical or prefix semantics (`missingScopes` in
  `libs/sdk/resource-guard/src/lib/scope.ts`). This is deliberate and is
  not changing.
- A token carrying only `agent:admin` therefore **does not** satisfy a route
  that requires `agent:readonly` — it gets a `403 insufficient_scope`, exactly
  as it would for any other unrelated missing scope.
- **A client that needs both must request both**, e.g.
  `scope=agent:readonly agent:admin`. Being capped at `admin` permits that
  request; it does not perform it for you.

`max_agent_mode` is a **maximum requestable ceiling**, not an implication
relation between the scopes.

### Enforcement: deny-by-default, untrusted `is_agent`

A reserved `agent:*` scope is granted **only** when **both** hold:

1. the client is classified as an agent via the fail-closed `isAgentClient`
   accessor (`isAgent === true`, never missing/null), **and**
2. the requested mode is within the client's **server-side** `max_agent_mode`
   cap.

`oauth_clients.max_agent_mode` is **operator-set server state** — provisioned
via the seed script or admin, and **never** accepted from a client's own
registration request (an escalation control must not be self-asserted). It is
**absent from the DCR request and response schemas entirely.** It defaults to
`NULL`, meaning **no agent mode is permitted**.

Consequences (all fail-closed):

- A client that **omits** `is_agent` is not an agent → **no** `agent:*` scope.
- A client with **no cap** (`NULL`) gets **no** `agent:*` scope — not even
  ReadOnly.
- An **unknown** stored mode parses to `null` and denies.
- A capped agent **cannot** obtain a higher mode (`admin`-capped → `agent:exec`
  rejected with `invalid_scope`).

### Where the cap is enforced

The cap is enforced on **every** path that can grant a reserved-mode scope, so
the control holds wherever the code is actually issued:

| Grant / surface           | Where                                                                                              |
| ------------------------- | -------------------------------------------------------------------------------------------------- |
| `/oauth/authorize`        | `findExceedingAgentScopesForClient` → `invalid_scope` redirect (fast path, prior consent covers).  |
| The `consent` step        | The same gate again when the person allows, before the code is issued: the common first-time path. |
| `authorization_code`      | `enforceAgentScopeCap` on the code's scopes at redemption: a cap lowered after consent applies.    |
| `refresh_token`           | `validateScopes` on the refreshed scope set (allowlist and cap) before rotation.                   |
| `client_credentials`      | `validateScopes(scope, client.scopes, toAgentScopeContext(client))` in the token endpoint.         |
| Token Exchange (RFC 8693) | `enforceAgentScopeCap` against the narrowed scope set before the delegated token is minted.        |

Provision an agent with a cap via the `seed-oauth-clients` manifest:

```jsonc
{
  "realm": "master",
  "clients": [
    {
      "client_id": "my-agent",
      "name": "My Agent",
      // Only authorization_code / refresh_token / client_credentials validate
      // here — the manifest is checked against the `grant_type` pg enum. The
      // token-exchange URN fails validation; see the note under §1.
      "grant_types": ["client_credentials"],
      "scopes": ["agent:readonly", "agent:admin"],
      "token_endpoint_auth_method": "client_secret_basic",
      "is_agent": true, // self-asserted classification
      "max_agent_mode": "admin", // operator-set ceiling — agent:exec stays denied
    },
  ],
}
```

```bash
DATABASE_URL="postgresql://qauth:${DB_PASSWORD}@localhost:5432/qauth" \
  pnpm nx run infra-db:db:seed-oauth-clients -- --manifest=/path/to/manifest.json
```

The client's secret is in a new file that only you can read, which the command names;
`--secrets-file=<path>` names one of your own. Store the secret, then delete the file.

---

## 4. Step-up authentication before dangerous operations

`resource-guard` emits the runtime `403 insufficient_scope` + `WWW-Authenticate`
challenge when a resource needs a scope the presented token lacks (shipped in
T1). The authorization-server half of that loop lives in `/oauth/authorize`:
when a client returns asking for an **increased** scope set, QAuth must not
silently widen an existing grant. Crossing into a more-privileged scope set is a
**step-up** — it requires a **fresh authentication** and/or **explicit
re-consent** (MCP 2026-07-28 incremental consent — the "Step-Up Authorization
Flow").

### What counts as "dangerous"

The classification is conservative and **server-side only** — never driven by a
client signal:

- any `write:*` scope (mutating access),
- the higher agent modes **`agent:admin`** and **`agent:exec`** (both are
  action-taking). `agent:readonly` is **not** dangerous, and
- every reserved admin scope, **`qauth:admin:*`** (#959): `qauth:admin:read`
  as much as `qauth:admin:security`. The account and developer APIs' scopes
  (`qauth:account:*`, `qauth:developer:*`) are not dangerous.

A dangerous scope steps up by the rules below in every environment profile
but `development`, which relaxes only this automatic step-up
([Environment-aware authorization](/operate/environment-authorization/)).
For the admin scopes the authorization endpoint is not the only gate: the admin
API runs a security operation only on a token whose sign-in is at most 300
seconds old, whatever the client or its environment profile
([Security operations](/reference/security-operations/#fresh-sign-in)).

### The decision

Evaluated from the requested scopes versus what a prior consent already covers,
plus the standard OIDC `prompt` / `max_age` request parameters:

- **Any newly-requested scope** beyond a prior consent ⇒ **re-consent**
  required (never auto-widen).
- **`prompt=consent`** ⇒ re-consent even with no elevation.
- **Any dangerous scope being granted** — whether newly elevated _or_ already
  covered by a remembered prior consent ⇒ **fresh login** required. A
  state-changing capability is only granted right after the user proves
  presence; a stale grant cannot satisfy it, and no client opt-in is involved.
- **`prompt=login`** ⇒ fresh login. A session at an upstream provider is not one: QAuth asks the
  provider to sign the person in again, and takes its answer alone only when the ID token's
  `auth_time` shows it did.
- **`max_age`** present and the session is older than it ⇒ fresh login
  (`max_age=0` demands a brand-new authentication; second-granularity flooring
  makes the post-login round-trip terminate instead of looping).

For an operator-flagged first-party client the prior consent is its
administrative consent, the requested scopes minus the dangerous ones, so a
dangerous scope, an admin scope included, always asks for re-consent and a
fresh login on a stale session; a `native_backend` client's request
counts as `prompt=login` whatever it says
([Hosted UI](/integrate/hosted-ui/#a-first-party-client)).

### The 403 → re-authorize → retry loop

```
1. Agent calls the resource with a token lacking the needed (e.g. write/exec) scope.
   → resource-guard returns 403 insufficient_scope + WWW-Authenticate scope hint.
2. Agent re-runs /oauth/authorize requesting the larger scope set.
   → the agent scope-mode cap is checked first; an over-cap agent:* scope
     yields an invalid_scope redirect.
   → step-up evaluation decides fresh login / re-consent is needed.
3. User re-authenticates on the ceremony page (and/or re-consents), creating a fresh session.
4. The request the interaction holds is decided again; the session is now fresh,
   step-up is satisfied, and the authorization code is issued.
```

### `prompt=none` (no UI allowed)

When the caller forbids UI but step-up would otherwise display a screen, the
authorize endpoint returns the matching OIDC error as an `error=` redirect
instead of silently elevating (OIDC Core §3.1.2.1):

| Condition                          | Error code             |
| ---------------------------------- | ---------------------- |
| A fresh authentication is required | `login_required`       |
| Only re-consent is required        | `consent_required`     |
| Generic interaction fallback       | `interaction_required` |

A fresh-login requirement takes precedence over a pending consent — the user
cannot consent before re-authenticating.

An agent client never skips the consent screen, even when a stored consent
covers the request: the screen names it as an AI agent and says how long it may
keep working ([Hosted UI](/integrate/hosted-ui/#an-ai-agent-client)). So
`prompt=none` from an agent answers `consent_required` whenever no fresh login
is needed (ADR-015 Decision 11).

For a client no operator provisioned (one registered through
`POST /oauth/register`, a Client ID Metadata Document or `POST /api/clients`),
these errors are shown on an issuer page with a link back to the client rather
than redirected automatically (RFC 9700 §4.11.2; see
[Errors](/integrate/oauth-flow/#errors)).

**An agent cannot sign in silently.** To go on without a person, it uses its
[refresh token](/integrate/oauth-flow/#refresh-token-rotation), which shows no
screen. An agent gets one when its client is registered for the `refresh_token`
grant and the person leaves **Remember this decision** ticked. Once a refresh is
refused with `invalid_grant`, the agent asks the person again, at
`/oauth/authorize` and without `prompt=none`.

---

## 5. Per-agent action audit

Every agent-attributable action is recorded as an event in the event store
(`token.issued`, `token.refresh_repeated`, `token.request_failed`, `step_up.elevated`; see
[Events](/reference/events/)). The agent attribution lives in the envelope and
the event's `data`:

| Member                  | What it records                                                                                                                                                                                                                                                          |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `subject`               | The end user the agent acted **on behalf of**. Absent for `client_credentials` (no subject user).                                                                                                                                                                        |
| `actor.id`              | The `client_id` **string** of the agent that performed the action. An event references no table, so the attribution survives deletion of the client row.                                                                                                                 |
| `actor.delegationChain` | The RFC 8693 `act` chain flattened to an ordered list of actor `client_id`s — the acting agent first, each following entry a prior actor. Absent when the token has no `act`.                                                                                            |
| `data.scopeMode`        | The effective agent scope mode (`readonly` \| `admin` \| `exec`) the action ran under — the highest-ranked mode present in the granted scope set. A rollup only: it does **not** imply the lower modes were granted. Absent when the action carries no agent-mode scope. |
| `data.delegationDepth`  | How many actors the `act` chain of the issued token holds.                                                                                                                                                                                                               |

What each grant attributes:

- **Token Exchange** — the subject is the user, the actor the agent with its
  delegation chain, `scopeMode` the highest granted agent mode. Failures are
  recorded too, as `token.request_failed` with the OAuth error and a reason
  code.
- **`client_credentials`** (agent acting as itself) — the actor is the client,
  with no chain and no subject user; `scopeMode` is set when the client is a
  verified agent. An ordinary (non-agent) machine client records **no**
  `scopeMode`.

**No tokens or secrets are ever recorded.** Only public client identifiers
reach an event — the `subject_token` / `actor_token`, client secrets and any
sensitive material never do, and the event contract's payload rules refuse an
event that would carry one.

The granted scopes (including every `agent:*` scope) are the event's
`data.scopes`; `scopeMode` is the rollup over them.

Before 0.2.0 these attributes were columns of the `audit_logs` table
(`actor_client_id`, `delegation_chain`, `scope_mode`). The table is read-only
since then; the upgrade copied its rows into the event store.

---

## See also

- [OAuth 2.1 Flow](/integrate/oauth-flow/) — the underlying endpoints with copy-paste
  `curl`, including the [Token Exchange](/integrate/oauth-flow/#token-exchange--agent-on-behalf-of-delegation-rfc-8693)
  section.
- [API Reference](/integrate/api-reference/) — endpoint contracts, including the
  `is_agent` DCR field and the token-exchange grant.
- [MCP Quickstart](/integrate/mcp-quickstart/) — end-to-end QAuth → MCP handshake.
- [Agent action event](/reference/agent-action-event/) — the event by which a resource is to report
  what an agent did with a token.
- [ADR-007: MCP-First Positioning](/reference/records/adr/007-mcp-first-positioning/) — why the
  agent-native layer is QAuth's differentiation.
- [`@qauth-labs/resource-guard`](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md) — the
  resource-server SDK that emits the `403 insufficient_scope` step-up challenge.
