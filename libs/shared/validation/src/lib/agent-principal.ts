import { z } from 'zod';

import { boundedArray, boundedRecord } from './bounded';
import {
  PROTECTED_RESOURCE_LIMITS,
  SCOPE_VALUE_PATTERN,
} from './protected-resource';

/**
 * THE RULES OF AN AGENT PRINCIPAL (ADR-014 §13, issue #1654): what its handle
 * looks like, and the shape of its root ceiling. The `agents` table's CHECKs
 * are built from the two handle patterns, so the database refuses what they
 * refuse.
 */

/** An agent's handle: 2 to 63 lower-case letters, digits and `-`, not starting with `-`. */
export const AGENT_HANDLE_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}$/;

/**
 * A handle that reads as a UUID, which no agent may have: a request names an
 * agent by its handle or by its id, so a value must never be both. It takes
 * every form PostgreSQL reads as a `uuid`, with a hyphen or none after each
 * four digits, and not only the one with five groups.
 */
export const AGENT_HANDLE_UUID_PATTERN = /^([0-9a-f]{4}-?){7}[0-9a-f]{4}$/;

/**
 * The name of a credential adapter: 1 to 32 lower-case letters, digits and `-`,
 * not starting with `-`. A root ceiling gives rights by it, as an agent type's
 * registered rights do (#1701), and a binding names its platform by it, so one
 * platform never has two spellings.
 */
export const CREDENTIAL_ADAPTER_NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** The bounds of a root ceiling: for its rights, those of registered rights (#1701). */
export const AGENT_ROOT_CEILING_LIMITS = Object.freeze({
  /** The most scopes: as many as the consent step lists. */
  scopes: PROTECTED_RESOURCE_LIMITS.scopes,
  /** The longest scope value the consent step shows. */
  scopeMaxLength: PROTECTED_RESOURCE_LIMITS.scopeMaxLength,
  /** The most credential adapters it gives rights at. */
  adapters: 16,
  /** The most locations, and the most actions, of one adapter. */
  locations: 64,
  actions: 64,
  /** The longest location, and the longest action, a request may ask for (#1695). */
  locationMaxLength: 512,
  actionMaxLength: 128,
});

/**
 * A location or an action, as `authorization_details` of the type `agent-task`
 * name it (ADR-014 §5): printable ASCII without spaces, compared as it is. An
 * entry in any other form would allow nothing, since no request can ask for it.
 */
const rightOf = (maxLength: number) =>
  z.string().regex(new RegExp(`^[!-~]{1,${maxLength}}$`));

/** A set of exact strings, as a list that holds each of them once. */
const setOf = (member: z.ZodString, max: number) =>
  boundedArray(
    z.array(member).refine((values) => new Set(values).size === values.length, {
      message: 'holds a value twice',
    }),
    max
  );

/**
 * The most a tree rooted in an agent may ask for (ADR-014 §13): its scopes,
 * and per credential adapter the locations and the actions. Every member is a
 * set of exact strings: nothing in it is a pattern, and its order says
 * nothing. What it does not name is not allowed.
 */
export const agentRootCeilingSchema = z.strictObject({
  scopes: setOf(
    z
      .string()
      .max(AGENT_ROOT_CEILING_LIMITS.scopeMaxLength)
      .regex(SCOPE_VALUE_PATTERN),
    AGENT_ROOT_CEILING_LIMITS.scopes
  ),
  rights: boundedRecord(
    z.record(
      z.string().regex(CREDENTIAL_ADAPTER_NAME_PATTERN),
      z.strictObject({
        locations: setOf(
          rightOf(AGENT_ROOT_CEILING_LIMITS.locationMaxLength),
          AGENT_ROOT_CEILING_LIMITS.locations
        ),
        actions: setOf(
          rightOf(AGENT_ROOT_CEILING_LIMITS.actionMaxLength),
          AGENT_ROOT_CEILING_LIMITS.actions
        ),
      })
    ),
    AGENT_ROOT_CEILING_LIMITS.adapters
  ),
});

/** The most a tree rooted in an agent may ask for: {@link agentRootCeilingSchema}. */
export type AgentRootCeiling = z.infer<typeof agentRootCeilingSchema>;
