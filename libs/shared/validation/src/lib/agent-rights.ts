import { z } from 'zod';

import { type AgentTaskDetail, exactString, holdsAll } from './agent-task';
import { boundedArray, boundedRecord } from './bounded';

/**
 * A bound on what an agent may do, and where: for each credential adapter, the
 * actions and the places (ADR-014 §5, #1701).
 *
 * An operator writes one for each agent type, `registered_rights`: the most any
 * agent of the type may ever hold. The person's approval alone would be no
 * bound, since the agent writes the request the person reads.
 *
 * {@link fitsAgentRights} holds an object of `authorization_details` to one.
 */

/** How many credential adapters one bound names at most. */
export const AGENT_RIGHTS_MAX_ADAPTERS = 16;
/** How many `actions`, and how many `locations`, it gives one adapter at most. */
export const AGENT_RIGHTS_MAX_ENTRIES = 64;

/**
 * The name of a credential adapter: 1 to 32 lower-case letters, digits and `-`,
 * not starting with `-`. Registered rights and an agent's root ceiling give
 * rights by it, and an agent's binding names its platform by it (#1654), so one
 * platform never has two spellings.
 *
 * QAuth's core does not know which ones there are, so it takes the name of none
 * too: a request may ask by that entry, and no adapter gives a credential for it.
 */
export const CREDENTIAL_ADAPTER_NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** A list an operator writes, each entry as a request may have it and once. It may be empty. */
const rightList = (maxLength: number) =>
  boundedArray(
    z.array(
      z
        .string()
        .regex(
          exactString(maxLength),
          `must be 1 to ${maxLength} printable ASCII characters without spaces`
        )
    ),
    AGENT_RIGHTS_MAX_ENTRIES
  )
    .superRefine((values, ctx) => {
      for (const [index, value] of values.entries()) {
        if (values.indexOf(value) === index) continue;
        ctx.addIssue({
          code: 'custom',
          message: `"${value}" is in the list already`,
          path: [index],
        });
      }
    })
    .meta({ uniqueItems: true });

const actionList = rightList(128);
const locationList = rightList(512);

/** `entry` by the name of a credential adapter, for at most `max` of them. */
const byAdapter = <T extends z.ZodType>(entry: T, max: number) =>
  boundedRecord(
    z.record(z.string().regex(CREDENTIAL_ADAPTER_NAME_PATTERN), entry, {
      // The issue of a name is the record's, which says no more than "invalid".
      error: ({ code }) =>
        code === 'invalid_key'
          ? 'a credential adapter is named with 1 to 32 lower-case letters, digits and hyphens, and starts with no hyphen'
          : undefined,
    }),
    max,
    `names more than ${max} credential adapters`
  );

/**
 * What an agent may hold, by the name of a credential adapter. An adapter it
 * does not name gives nothing, so `{}` gives no right at all.
 *
 * An entry without `locations` sets no bound on the places; one with an empty
 * list allows none.
 */
export const agentRightsSchema = byAdapter(
  z.strictObject({
    actions: actionList,
    locations: locationList.optional(),
  }),
  AGENT_RIGHTS_MAX_ADAPTERS
);

export type AgentRights = z.infer<typeof agentRightsSchema>;

/**
 * A JSON Merge Patch (RFC 7396) of an {@link AgentRights}: `null` takes an
 * adapter away, or the bound an adapter has on its places. It may name every
 * adapter there is and as many new ones. What it makes is held to
 * {@link agentRightsSchema}.
 */
export const agentRightsPatchSchema = byAdapter(
  z
    .strictObject({
      actions: actionList.optional(),
      locations: locationList.nullable().optional(),
    })
    .nullable(),
  2 * AGENT_RIGHTS_MAX_ADAPTERS
);

/** The rights one object of `authorization_details` asks for. */
export type AgentTaskRights = Pick<AgentTaskDetail, 'actions' | 'locations'>;

/**
 * The credential adapters whose entry in `rights` holds all of what an object
 * asks for, in the order of `rights`: every action of it and, where the entry
 * lists places, every place. The rights of two adapters are never put together
 * for one object: an action that one gives at its places would be given at the
 * other's.
 *
 * Strings are equal or they are not (ADR-014 §5): no prefix, no wildcard. None
 * for an object without `actions`, which asks for nothing.
 */
export function adaptersHolding(
  { actions, locations }: AgentTaskRights,
  rights: AgentRights
): string[] {
  if (actions === undefined) return [];
  return Object.entries(rights)
    .filter(
      ([, held]) =>
        holdsAll(held.actions, actions) &&
        (held.locations === undefined ||
          (locations !== undefined && holdsAll(held.locations, locations)))
    )
    .map(([adapter]) => adapter);
}

/**
 * Whether what an object asks for is within `rights`: one adapter holds all of
 * it ({@link adaptersHolding}). An object without `actions` asks for nothing and
 * is within any bound.
 */
export function fitsAgentRights(
  asked: AgentTaskRights,
  rights: AgentRights
): boolean {
  return (
    asked.actions === undefined || adaptersHolding(asked, rights).length > 0
  );
}
