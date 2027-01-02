import { protectedResourceIndicatorProblem } from '@qauth-labs/shared-validation';
import { z } from 'zod';

/**
 * The Authority Tree's settings: its switch (ADR-014 "Decision", ADR-018 §9,
 * issue #1660), how long its ledger is kept (ADR-014 §2, #1672), which
 * resources get an agent's token as a bearer (ADR-014 §3, #1691), how many
 * nodes a tree may have at once (#1694), how soon a revocation works at a
 * resource (ADR-014 §6, #1703) and how old a report of an agent's action may be
 * (ADR-014 §7, #1678).
 *
 * `AUTHORITY_TREE_ENABLED` gates everything of ADR-014: with it off, no tree
 * id is minted, no ledger row is written, no gate of the tree is evaluated,
 * and every token and token exchange is what it was before the switch
 * existed. It requires `DPOP_ENABLED` (ADR-017 "Phasing"), which the auth
 * server's schema checks, since the two keys are in two schemas. A plain
 * `z.object`, so the auth server can spread its `.shape`.
 */

/** A resource of `AGENT_RESOURCE_REVOCATION_WINDOWS`, and how long a tree's token for it may live. */
export interface ResourceRevocationWindow {
  /** The resource indicator, as written: compared with a token's `aud` exactly. */
  readonly resource: string;
  readonly seconds: number;
}

/** The bounds of a window, in seconds, and the one of an entry that names none. */
const REVOCATION_WINDOW = Object.freeze({ min: 10, max: 900, default: 300 });

/** The entries of a list that is separated by spaces or commas. */
const listed = (value: string): string[] =>
  value.split(/[\s,]+/).filter((entry) => entry.length > 0);

/**
 * An entry of `AGENT_RESOURCE_REVOCATION_WINDOWS`, `<resource>` or
 * `<resource>|<seconds>`. A URI holds no unescaped `|`, so the last one begins the
 * number. `seconds` is `NaN` when what follows it is no whole number.
 */
function revocationWindowOf(entry: string): ResourceRevocationWindow {
  const separator = entry.lastIndexOf('|');
  if (separator === -1)
    return { resource: entry, seconds: REVOCATION_WINDOW.default };
  const seconds = entry.slice(separator + 1);
  return {
    resource: entry.slice(0, separator),
    seconds: /^\d+$/.test(seconds) ? Number(seconds) : Number.NaN,
  };
}

/** What is wrong with a window, or `undefined`. */
function revocationWindowProblem({
  resource,
  seconds,
}: ResourceRevocationWindow): string | undefined {
  const { min, max } = REVOCATION_WINDOW;
  return (
    protectedResourceIndicatorProblem(resource) ??
    (seconds >= min && seconds <= max
      ? undefined
      : `has no whole number of seconds from ${min} to ${max} after its last |`)
  );
}

/**
 * Authority Tree environment configuration schema.
 */
export const authorityTreeEnvSchema = z.object({
  /**
   * Turn the Authority Tree on (ADR-014). `'true'` / `'false'`, blank is
   * unset. Default off.
   */
  AUTHORITY_TREE_ENABLED: z
    .preprocess(
      (value) =>
        typeof value === 'string' && value.trim() === '' ? undefined : value,
      z.enum(['true', 'false']).optional()
    )
    .transform((value) => value === 'true'),

  /**
   * How long, in days, a row of the agent token ledger is kept once its token
   * has expired (ADR-014 §2, #1672). The purge runs whatever
   * `AUTHORITY_TREE_ENABLED` says, so the rows written while it was on still
   * go. Default 90. At least a day and at most ten years.
   */
  AGENT_LEDGER_RETENTION_DAYS: z.coerce
    .number()
    .int()
    .min(1)
    .max(3650)
    .default(90),

  /**
   * The resources that take an agent's token only as `Bearer` (ADR-014 §3,
   * #1691), separated by spaces or commas: a token an agent type narrows to one
   * of them alone is bound to no key. Empty by default: every token of an agent
   * type is bound.
   *
   * Each entry is a resource indicator, by the rules a realm's resources are
   * registered by, and is compared with the token's `aud` exactly, so it is kept
   * as written. A QAuth API audience (`urn:qauth:aud:`) is refused with the rest:
   * none of those APIs may be reached with a token that a copy is enough for, and
   * the credential service of ADR-014 §9 is in that namespace too. A client's
   * `client_id` and a realm's own URLs cannot be told here: the token endpoint
   * keeps a token for one bound, whatever is listed.
   */
  AGENT_BEARER_LEAF_RESOURCES: z
    .string()
    .default('')
    .transform((value) => [...new Set(listed(value))])
    .superRefine((resources, ctx) => {
      for (const resource of resources) {
        const problem = protectedResourceIndicatorProblem(resource);
        if (problem !== undefined)
          ctx.addIssue({ code: 'custom', message: `${resource} ${problem}` });
      }
    }),

  /**
   * The most live nodes one tree may have (ADR-014 §4, #1694): agents under a key
   * of their own whose token is neither revoked nor expired, the root's among
   * them. An exchange that would start one more is refused. It bounds what a
   * stolen key of a node starts, which goes round the quota of the program that
   * starts agents. Default 200, from 1 to 1000.
   */
  AGENT_TREE_MAX_LIVE_NODES: z.coerce
    .number()
    .int()
    .min(1)
    .max(1000)
    .default(200),

  /**
   * The resources that are promised a revocation window of their own (ADR-014 §6,
   * #1703), separated by spaces or commas, each `<resource>` for 300 seconds or
   * `<resource>|<seconds>` for 10 to 900. Every token of a tree whose `aud` names one
   * lives at most that long, in every environment, since a resource that checks a
   * token by itself accepts it until it expires. Empty by default.
   *
   * A window only shortens: a token that lives shorter anyway stays as it is. Each
   * resource is written as in `AGENT_BEARER_LEAF_RESOURCES` and held to the same
   * rules. One listed twice is refused, as only one of its windows could be meant.
   */
  AGENT_RESOURCE_REVOCATION_WINDOWS: z
    .string()
    .default('')
    .transform((value, ctx): readonly ResourceRevocationWindow[] => {
      const seen = new Set<string>();
      return listed(value).map((entry) => {
        const window = revocationWindowOf(entry);
        const problem =
          revocationWindowProblem(window) ??
          (seen.has(window.resource) ? 'lists a resource twice' : undefined);
        if (problem !== undefined)
          ctx.addIssue({ code: 'custom', message: `${entry} ${problem}` });
        seen.add(window.resource);
        return window;
      });
    }),

  /**
   * How old the report of an agent's action may be when it comes, in seconds
   * (ADR-014 §7, #1678): by the `iat` of the event, which its sender signed. An
   * older one is refused, so a copy of an event is of no use for longer. Nothing
   * reads it yet: the endpoint that takes the reports is #1708. Default 300, from a
   * minute to an hour.
   */
  AGENT_EVENT_WINDOW: z.coerce.number().int().min(60).max(3600).default(300),
});

export type AuthorityTreeEnv = z.infer<typeof authorityTreeEnvSchema>;
