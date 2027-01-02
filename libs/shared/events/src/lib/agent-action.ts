import { z } from 'zod';

/**
 * The event that reports what an agent did (ADR-014 §7 and §9, #1658): what a
 * resource, or a node of an Authority Tree, says of one action in a Security
 * Event Token it signs and QAuth receives. The events of `ssf-mapping.ts` go the
 * other way, and this is no type of the event store.
 *
 * Everything in it is the sender's claim. QAuth takes the agent, its type and its
 * tree from its own record of the token `sub_id` names, so an event that has an
 * `agent` member, or any other than the ones below, is refused.
 *
 * Each rule has its cases in `test-vectors/agent/action-event.json`, which every
 * sender is tested against too. A change of a rule is a new version of the type.
 */

/**
 * The event's type. ADR-014 §7 gives it the form of an `https` address, where the
 * events QAuth sends have a URN. It is a name: nothing fetches it, and it need not
 * resolve.
 */
export const QAUTH_AGENT_ACTION =
  'https://schemas.qauth.dev/secevent/agent-action/v1-rc.0';

/** The action of a push: the one whose event may list `commits` (ADR-014 §9). */
const GIT_PUSH = 'git-push';

/**
 * 1 to `max` characters and no control character, which the bidirectional ones are
 * too: they turn around the text that the owner reads beside them. A character is
 * a code point, so that every language counts the same, and a lone surrogate is none.
 */
const text = (max: number) =>
  z
    .string()
    .regex(
      new RegExp(`^[^\\p{Cc}\\p{Bidi_Control}\\p{Cs}]{1,${max}}$`, 'u'),
      `must be 1 to ${max} characters without control characters`
    );

/**
 * What the `purpose` of an `agent-task` may not hold either
 * (`@qauth-labs/shared-validation`, which a shared library cannot import): what
 * prints nothing of its own, and more marks on one letter than writing needs. A
 * test of the auth server holds the two rules to each other.
 */
const NOT_PRINTABLE =
  /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u;
const PILED_MARKS = /[\p{Mn}\p{Me}]{5}/u;

const isPrintable = (value: string): boolean =>
  /\S/u.test(value) && !NOT_PRINTABLE.test(value) && !PILED_MARKS.test(value);

const TOOL_MAX_CHARACTERS = 128;
const REASON_MAX_BYTES = 200;

const isTool = (value: string): boolean =>
  Array.from(value).length <= TOOL_MAX_CHARACTERS && isPrintable(value);

const isReason = (value: string): boolean =>
  new TextEncoder().encode(value).length <= REASON_MAX_BYTES &&
  isPrintable(value) &&
  value === value.normalize('NFC');

/** What the event says of the action. An absent member is left out, never `null`. */
export const agentActionSchema = z
  .strictObject({
    /** What was done, such as `git-push`. */
    action: z.string().regex(/^[a-z][a-z0-9._:-]{0,63}$/),
    /**
     * What it was done to: the resource's identifier, or a place within it. Unlike
     * `tool`, it may hold what prints nothing: it is required, and refusing it loses
     * the report. Whatever shows it makes such a character visible.
     */
    resource: text(2048),
    /** Whether the sender let it happen. */
    decision: z.enum(['allow', 'deny']),
    /** How it ended. Nothing ended that was not allowed. */
    outcome: z.enum(['ok', 'error']).optional(),
    /** The tool that was called. */
    tool: z
      .string()
      .refine(
        isTool,
        `must be 1 to ${TOOL_MAX_CHARACTERS} characters of printable text`
      )
      .optional(),
    /**
     * The SHA-256 of the RFC 8785 form of the tool's arguments, which stay with the
     * resource. The last character has four of its six bits from the hash and two
     * zeros, so one hash has one spelling and two logs compare as text.
     */
    arguments_digest: z
      .string()
      .regex(/^sha-256:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/)
      .optional(),
    /** The commits of a push, also of one that was denied or failed. */
    commits: z
      // Zod counts a list that is too long and reads no hash of it.
      .array(z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/))
      .max(256)
      .min(1)
      .optional(),
    /** The model that asked for the action, as the sender was told. */
    model: z
      .string()
      .regex(/^[A-Za-z0-9._:/-]{1,128}$/)
      .optional(),
    /** Why, in the sender's words. Whatever shows it escapes it. */
    reason: z
      .string()
      .refine(
        isReason,
        `must be 1 to ${REASON_MAX_BYTES} bytes of printable text in Unicode NFC`
      )
      .optional(),
  })
  .refine(
    ({ decision, outcome }) => outcome === undefined || decision === 'allow',
    { path: ['outcome'], message: 'is only for an action that was allowed' }
  )
  .refine(
    ({ action, commits }) => commits === undefined || action === GIT_PUSH,
    { path: ['commits'], message: `is only for the action ${GIT_PUSH}` }
  );

/** One action of an agent, as its event reports it. */
export type AgentAction = z.infer<typeof agentActionSchema>;

/**
 * The claims of a Security Event Token that say which token the agent acted with
 * and what it did. `sub_id` has the `jwt_id` format of SSF 1.0 §3.5.1. Every other
 * claim is left out of the result: `toe`, when it happened, and `txn`, which joins
 * the reports of one call, are the token's own (rfc8417@rfc8417 §2.2).
 */
export const agentActionClaimsSchema = z.object({
  sub_id: z.strictObject({
    format: z.literal('jwt_id'),
    /** The `iss` of the access token. */
    iss: text(2048),
    /** The `jti` of the access token. */
    jti: text(255),
  }),
  /** This event and no other. */
  events: z.strictObject({ [QAUTH_AGENT_ACTION]: agentActionSchema }),
});

export type AgentActionClaims = z.infer<typeof agentActionClaimsSchema>;
