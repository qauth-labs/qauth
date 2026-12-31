import { defineKeys } from '../types';

/**
 * The Authority Tree (ADR-014, issue #1660): the keys of
 * `authorityTreeEnvSchema`.
 *
 * `shared`: two nodes that disagree on the switch would mint the tokens of
 * one tree under two rules. `advanced`, and not `experimental`: ADR-018 §3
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
    docs: 'Turn the Authority Tree (ADR-014) on, which is being built: so far, a token exchange then gives an agent only scopes it is registered for; it needs `DPOP_ENABLED=true`, without which the server refuses to start, and `qauth realm check-authority-tree` lists the agent clients of a realm that it is about.',
  },
]);
