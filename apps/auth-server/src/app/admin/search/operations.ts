import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE SEARCH BOX AND THE TOKEN INSPECTOR OF THE ADMIN API (#607, ADR-020 §5
 * criterion 3, ADR-019 Decision 9).
 *
 * `search.run` finds the realm's accounts, clients, sessions (by `sid`) and
 * revoked access tokens (by `jti`) for one query, in groups: what the admin
 * console's command palette shows. `tokens.inspect` reads a pasted JWT of the
 * realm: the key that signed it and its state, its expiry, `jti`, `sid`,
 * scopes and audience, and whether it, its session or its key was revoked.
 *
 * Both are reads: they change nothing and store nothing.
 * - `search.run` needs `users.read`; its clients' and tokens' groups need
 *   `clients.read` too, and are absent for a caller without it.
 * - `tokens.inspect` needs `clients.read`: a token is what a client was
 *   issued. Each caller's inspections are counted
 *   (`TOKEN_INSPECT_RATE_LIMIT`) beside the ceiling every admin call has, and
 *   the token is never logged, stored or answered: the audit row holds no
 *   request body.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the search box's and the token inspector's operations. */
export const SEARCH_OPERATION_IDS = Object.freeze({
  run: 'search.run',
  inspectToken: 'tokens.inspect',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const SEARCH_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: SEARCH_OPERATION_IDS.run,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "Find the realm's accounts, clients, sessions and revoked access tokens for one query, in groups: by part of a name, an address or a client_id, or by a whole id, sid or jti.",
    },
    {
      id: SEARCH_OPERATION_IDS.inspectToken,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        'Read a pasted JWT of the realm: the key that signed it and its state, its expiry, jti, sid, scopes and audience, and whether it, its session or its key was revoked. A token the realm did not issue is answered as such, and nothing of it.',
    },
  ]);
