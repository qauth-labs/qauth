import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE CIMD VALIDATOR OF THE ADMIN API (#604, ADR-020 §3, ADR-019 Decision 7).
 *
 * `cimd.validate` answers what a realm would make of the Client ID Metadata
 * Document at a URL, as the developer API's `developer.cimd.validate` does
 * for a signed-in developer: the verdict authorization would reach and every
 * finding, never the document. It is the operation `qauth cimd validate`
 * calls in remote mode, with the CLI's admin token.
 *
 * A read: it changes nothing and stores nothing, so it needs `clients.read`,
 * which every built-in role holds, and `qauth:admin:read`. A realm-local admin
 * validates against their own realm's policy only.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the CIMD operations. */
export const CIMD_OPERATION_IDS = Object.freeze({
  validate: 'cimd.validate',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const CIMD_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: CIMD_OPERATION_IDS.validate,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        'Validate the Client ID Metadata Document at a URL against the realm: fetch it as authorization does, and answer every finding with its fix, never the document.',
    },
  ]);
