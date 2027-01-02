import { z } from 'zod';

import { type AgentTaskDetail, exactString, holdsAll } from './agent-task';
import { boundedArray, boundedRecord } from './bounded';

/**
 * A bound on what an agent may do, and where: for each credential adapter, the
 * actions and the places (ADR-014 §5, #1701).
 *
 * An operator writes one for each agent type, `registered_rights`: the most any
 * agent of the type may ever hold. The person's approval alone would be no
 * bound, since the agent writes the request the person reads. The `rights` of an
 * agent's root ceiling are another, its owner's (#1705).
 *
 * {@link fitsAgentRights} holds an object of `authorization_details` to one, or to
 * several at once.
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

/**
 * What an agent may hold, by the name of a credential adapter. An adapter it
 * does not name gives nothing, so `{}` gives no right at all.
 *
 * An entry without `locations` sets no bound on the places; one with an empty
 * list allows none.
 */
export const agentRightsSchema = boundedRecord(
  z.record(
    z.string().regex(CREDENTIAL_ADAPTER_NAME_PATTERN),
    z.strictObject({
      actions: rightList(128),
      locations: rightList(512).optional(),
    }),
    {
      // The issue of a name is the record's, which says no more than "invalid".
      error: ({ code }) =>
        code === 'invalid_key'
          ? 'a credential adapter is named with 1 to 32 lower-case letters, digits and hyphens, and starts with no hyphen'
          : undefined,
    }
  ),
  AGENT_RIGHTS_MAX_ADAPTERS,
  `names more than ${AGENT_RIGHTS_MAX_ADAPTERS} credential adapters`
);

export type AgentRights = z.infer<typeof agentRightsSchema>;

/** The rights one object of `authorization_details` asks for. */
export type AgentTaskRights = Pick<AgentTaskDetail, 'actions' | 'locations'>;

/** One bound or more that hold together: none of them widens another. */
export type AgentRightsBounds = readonly [AgentRights, ...AgentRights[]];

/**
 * The credential adapters whose entry in each of `bounds` holds all of what an
 * object asks for, in the order of the first one: every action of it and, where
 * the entry lists places, every place. The rights of two adapters are never put
 * together for one object: an action that one gives at its places would be given
 * at the other's. Nor do two bounds allow an object by an adapter each: neither
 * adapter may give it.
 *
 * Strings are equal or they are not (ADR-014 §5): no prefix, no wildcard. None
 * for an object without `actions`, which asks for nothing.
 */
export function adaptersHolding(
  { actions, locations }: AgentTaskRights,
  ...bounds: AgentRightsBounds
): string[] {
  if (actions === undefined) return [];
  const [names, ...others] = bounds.map((rights) =>
    Object.entries(rights)
      .filter(
        ([, held]) =>
          holdsAll(held.actions, actions) &&
          (held.locations === undefined ||
            (locations !== undefined && holdsAll(held.locations, locations)))
      )
      .map(([adapter]) => adapter)
  );
  return (names ?? []).filter((adapter) =>
    others.every((other) => other.includes(adapter))
  );
}

/**
 * Whether what an object asks for is within every one of `bounds`: one adapter
 * holds all of it in each ({@link adaptersHolding}). An object without `actions`
 * asks for nothing and is within any bound.
 */
export function fitsAgentRights(
  asked: AgentTaskRights,
  ...bounds: AgentRightsBounds
): boolean {
  return (
    asked.actions === undefined || adaptersHolding(asked, ...bounds).length > 0
  );
}
