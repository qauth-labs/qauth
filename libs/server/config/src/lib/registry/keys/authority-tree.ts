import { defineKeys } from '../types';

/**
 * The Authority Tree (ADR-014, issue #1660): the keys of
 * `authorityTreeEnvSchema`.
 *
 * `shared`: two nodes that disagree on the switch would mint the tokens of
 * one tree under two rules, and with two retentions the shorter would win.
 * `advanced`, and not `experimental`: ADR-018 §3
 * makes the Authority Tree stable in 1.0, and only its pass-through leg is an
 * experimental item. Until then, what the switch turns on may still change in
 * a minor release.
 */
export const AUTHORITY_TREE_KEYS = defineKeys([
  {
    name: 'AUTHORITY_TREE_ENABLED',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: 'false',
    since: '0.4.1',
    docs: 'Turn the Authority Tree (ADR-014) on, which is being built: so far it holds an agent type, an agent client with a `max_agent_mode`, to `private_key_jwt` with a strict assertion, to the grants of a tree and to a DPoP proof with a nonce at each token request, and stops one that uses a secret or `client_credentials` or sends no proof; the access tokens an agent gets by the authorization code of a person’s approval, and those made of them, name their tree in `tree_id`, and a refresh of one issues no audience added since the approval; those of the approval and of its refreshes name in `aud` the agent types of the client’s `spawn_allowlist`, without which none of those could exchange them; an agent type may say in `authorization_details` what it asks to do, within its client’s `registered_rights`, which the person sees and its tokens carry; a token exchange gives an agent only scopes it is registered for; and an agent starts another of its `spawn_allowlist` under a DPoP key of that one’s own with a spawn assertion it signs, in a tree at most four deep, and names in `authorization_details` what the started agent, or a narrower token of its own, may do of what it may: a token it names nothing for has no `authorization_details`, and still has its scopes; the account, developer and admin APIs refuse a token that carries `tree_id`; a person creates and changes agents of their own through the account API, and sees and ends there the sessions of agents that act for them, one or all at once; a client that revokes an access token of a tree ends its node with every node below it, and with the root’s the whole tree, and a node ends itself or one below it by the `jti` of a token, at `/agent/v1-rc.0`; an agent exchanges a token for a credential of another platform at `/credentials/v1-rc.0`, where an adapter of `AGENT_CREDENTIAL_ADAPTERS` is loaded; a tree ends with the refresh token of the agent the person approved, whatever revokes it, and a person who signs out keeps their agents: one session ended and a sign-out everywhere leave the trees alone, and an admin’s sign-out does not; a refresh while it is off again ends its tree for good, so change it on every node at once; it needs `DPOP_ENABLED=true`, without which the server refuses to start, and `qauth realm check-authority-tree` names the agent clients of a realm that it would stop.',
  },
  {
    name: 'AGENT_LEDGER_RETENTION_DAYS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '90',
    since: '0.4.1',
    docs: 'The days a row of the agent token ledger, the record of every token minted in an Authority Tree, is kept after its token expired, before the hourly `agent-ledger-purge` job deletes it; a tree that goes on keeps its first row and the rows above each unexpired token for as long as it needs them, and the record of what was ended in a tree is kept as many days after the end, as is that of each request for a credential of another platform after the credential expired or the request was refused, and what was reported of an agent’s actions as many after the report came, unless the whole tree is deleted before; from 1 to 3650.',
  },
  {
    name: 'AGENT_BEARER_LEAF_RESOURCES',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '',
    since: '0.4.1',
    docs: 'The resources, separated by spaces or commas, that take an agent’s token only as `Bearer`: while `AUTHORITY_TREE_ENABLED` is on, a token that an agent type narrows to one of them alone is bound to no DPoP key, so a copy of it works until it expires; each is written exactly as the token’s `aud` has it, and boot refuses one that is no absolute URI, has a fragment or is a QAuth API audience (`urn:qauth:aud:`); empty, every token of an agent type is bound to its key.',
  },
  {
    name: 'AGENT_TREE_MAX_LIVE_NODES',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '200',
    since: '0.4.1',
    docs: 'The most live nodes one Authority Tree may have: while `AUTHORITY_TREE_ENABLED` is on, a token exchange that would start one more is refused with `invalid_request`; a node is an agent under a DPoP key of its own, or one token that proves no key, and is live while a token of it is neither revoked nor expired, the root’s included; renewing a live node is not counted; it bounds what a stolen key of an agent can start; from 1 to 1000.',
  },
  {
    name: 'AGENT_RESOURCE_REVOCATION_WINDOWS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '',
    since: '0.4.1',
    docs: 'The resources, separated by spaces or commas, at which a revocation of an agent’s token must work sooner than it does elsewhere: while `AUTHORITY_TREE_ENABLED` is on, every access token of an Authority Tree whose `aud` names one of them lives at most the seconds written after it, as in `https://r.example|60`, from 10 to 900, or 300 where none are written, in every environment; with several in one `aud` the shortest counts, and a window never makes a token live longer; each resource is written exactly as the token’s `aud` has it, and boot refuses an entry that is no absolute URI, has a fragment, is a QAuth API audience (`urn:qauth:aud:`), names a resource a second time or has another number; empty, a token of a tree lives at most 300 seconds, 900 for a `development` client.',
  },
  {
    name: 'AGENT_EVENT_WINDOW',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '300',
    since: '0.4.1',
    docs: 'How many seconds old the report of an agent’s action may be when it comes, by the `iat` of the event; an older one is to be refused; no endpoint of this release takes such a report, so nothing reads the key yet; from 60 to 3600.',
  },
]);
