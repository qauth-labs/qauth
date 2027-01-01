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
    docs: 'Turn the Authority Tree (ADR-014) on, which is being built: so far it holds an agent type, an agent client with a `max_agent_mode`, to `private_key_jwt` with a strict assertion and to the grants of a tree, and stops one that uses a secret or `client_credentials`; the access tokens an agent gets by the authorization code of a person’s approval, and those made of them, name their tree in `tree_id`, and a refresh of one issues no audience added since the approval; those of the approval and of its refreshes name the agent types of the client’s `spawn_allowlist` in `aud`, so that those may exchange them; an agent type may say in `authorization_details` what it asks to do, which the person sees and its tokens carry; and a token exchange gives an agent only scopes it is registered for; a refresh while it is off again ends its tree for good, so change it on every node at once; it needs `DPOP_ENABLED=true`, without which the server refuses to start, and `qauth realm check-authority-tree` names the agent clients of a realm that it would stop.',
  },
  {
    name: 'AGENT_LEDGER_RETENTION_DAYS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'authority-tree',
    default: '90',
    since: '0.4.1',
    docs: 'The days a row of the agent token ledger, the record of every token minted in an Authority Tree, is kept after its token expired, before the hourly `agent-ledger-purge` job deletes it; a tree that goes on keeps its first row and the rows above each unexpired token for as long as it needs them; from 1 to 3650.',
  },
]);
