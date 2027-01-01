import { z } from 'zod';

import { boundedArray } from './bounded';

/**
 * What an agent asks to do, and where: the one type of
 * `authorization_details` QAuth takes (ADR-014 §5, #1695).
 *
 * An agent type sends it in an authorization request, the person sees it on the
 * consent step, and the tokens of the grant carry it. A token exchange names what
 * of it the new token has (#1710). Its `locations` and `actions` are rights; its
 * `purpose` and `task` are what the agent says about itself. No rule reads
 * `purpose`, `task` or `session_ref`.
 *
 * {@link parseAgentTaskRequest} reads an authorization request,
 * {@link parseAgentTaskPart} a token exchange, and {@link agentTaskDetailsSchema}
 * everything QAuth wrote from them: a row, a claim, an answer. All hold a value to
 * the same limits and give its members in the same order, whatever order they
 * came in. None changes a string: rfc9396@rfc9396 §12 has strings compared
 * as they are, with no normalization.
 */

/** The `type` of the one kind of `authorization_details` QAuth knows. */
export const AGENT_TASK_TYPE = 'https://schemas.qauth.dev/agent-task/v1-rc.0';

/** The longest `authorization_details` a request or a spawn assertion may have, in bytes of UTF-8. */
export const AGENT_TASK_REQUEST_MAX_BYTES = 4096;

/** How many objects one request, and so one token, holds at most. */
const MAX_OBJECTS = 8;
/** How many `locations`, and how many `actions`, one object holds at most. */
const MAX_ENTRIES = 32;
const PURPOSE_MAX_BYTES = 200;

/**
 * A character that prints nothing of its own: the Unicode category Other
 * (controls, the bidirectional and zero-width format characters, lone
 * surrogates, private use, unassigned), the line separators, every character a
 * font draws as nothing (the variation selectors and the Hangul fillers among
 * them) and the blank Braille pattern. The person would not see that it is there,
 * and whoever reads the token would.
 */
const NOT_PRINTABLE =
  /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u;

/**
 * More marks on one letter than writing needs: they are drawn on top of each
 * other, over the lines above, which on the consent step are the rights.
 */
const PILED_MARKS = /[\p{Mn}\p{Me}]{5}/u;

const isPurpose = (value: string): boolean =>
  new TextEncoder().encode(value).length <= PURPOSE_MAX_BYTES &&
  !NOT_PRINTABLE.test(value) &&
  !PILED_MARKS.test(value) &&
  /\S/u.test(value) &&
  value === value.normalize('NFC');

/** An action or a place: printable ASCII without spaces, compared as it is. */
export const exactString = (maxLength: number): RegExp =>
  new RegExp(`^[!-~]{1,${maxLength}}$`);

/** A list of rights: exact strings, each once. */
const entries = (maxLength: number) =>
  boundedArray(
    z
      .array(z.string().regex(exactString(maxLength)))
      .min(1)
      .refine((values) => new Set(values).size === values.length),
    MAX_ENTRIES
  );

const type = z.literal(AGENT_TASK_TYPE);
const purpose = z
  .string()
  .min(1)
  .max(PURPOSE_MAX_BYTES)
  .refine(isPurpose)
  .optional();
const task = z
  .string()
  .regex(/^[a-z0-9][a-z0-9-]{0,63}$/)
  .optional();
const rights = {
  locations: entries(512).optional(),
  actions: entries(128).optional(),
};
const sessionRef = z.string().regex(/^[ -~]{1,128}$/);

/** One list of rights without the other would read as "everything". */
const hasBothRightsOrNone = (object: {
  readonly locations?: unknown;
  readonly actions?: unknown;
}): boolean =>
  (object.locations === undefined) === (object.actions === undefined);

/** One object as it is granted: the members in this order. */
const agentTaskDetailSchema = z
  .strictObject({
    type,
    purpose,
    task,
    /** The `jti` of the token a child was made from. QAuth alone writes it, never on a root. */
    caused_by: z.uuid().optional(),
    ...rights,
  })
  .refine(hasBothRightsOrNone);

/** One granted object: what the type's `authorization_details` say of a token. */
export type AgentTaskDetail = z.infer<typeof agentTaskDetailSchema>;

/**
 * The `authorization_details` of a grant, as QAuth stores and sends them. What
 * comes from a `jsonb` column goes through it, since the database gives the
 * members of an object in an order of its own.
 */
export const agentTaskDetailsSchema = boundedArray(
  z.array(agentTaskDetailSchema).min(1),
  MAX_OBJECTS
);

/** What an authorization request asks for, once it is read. */
export const agentTaskRequestSchema = z.strictObject({
  /** The objects to grant. Absent when the request said no more than its `session_ref`. */
  details: agentTaskDetailsSchema.optional(),
  /**
   * The id the asking program gives its own session. Taken out of the objects:
   * the person sees it and the ledger's root row has it, but no token does.
   */
  sessionRef: sessionRef.optional(),
});

export type AgentTaskRequest = z.infer<typeof agentTaskRequestSchema>;

/** The members an agent writes of one object, wherever it writes one. */
const writtenMembers = { type, purpose, task, ...rights };

/** The objects of an authorization request. */
const requestedSchema = boundedArray(
  z
    .array(
      z.strictObject({
        ...writtenMembers,
        session_ref: sessionRef.optional(),
      })
    )
    .min(1),
  MAX_OBJECTS
);

/** The objects of a token exchange: a `session_ref` is the root's alone. */
const partSchema = boundedArray(
  z.array(z.strictObject(writtenMembers)).min(1),
  MAX_OBJECTS
);

/** What a member must be, for the developer whose request it refuses. */
const MEMBER_RULES: Readonly<Record<string, string>> = {
  type: `must be ${AGENT_TASK_TYPE}`,
  purpose: `must be 1 to ${PURPOSE_MAX_BYTES} bytes of printable text in Unicode NFC`,
  task: 'must be 1 to 64 lower-case letters, digits and hyphens, and start with no hyphen',
  locations: `must be 1 to ${MAX_ENTRIES} different strings of 1 to 512 printable ASCII characters without spaces`,
  actions: `must be 1 to ${MAX_ENTRIES} different strings of 1 to 128 printable ASCII characters without spaces`,
  session_ref: 'must be 1 to 128 printable ASCII characters',
};

/** What is wrong with a request. It names a place in it and never repeats a value of it. */
function problemOf(issue: z.core.$ZodIssue | undefined): string {
  const [index, member] = issue?.path ?? [];
  if (index === undefined)
    return `authorization_details must be a JSON array of 1 to ${MAX_OBJECTS} objects`;
  const object = `authorization_details[${String(index)}]`;
  const rule = MEMBER_RULES[String(member)];
  if (rule !== undefined) return `${object}.${String(member)} ${rule}`;
  return issue?.code === 'unrecognized_keys'
    ? `${object} has a member a request may not have`
    : `${object} must be an object`;
}

/** Whether every one of `values` is the same, or every one is absent. */
const allTheSame = (values: readonly unknown[]): boolean =>
  new Set(values).size <= 1;

/** What is wrong with what a client sent, for an `error_description`. */
interface Problem {
  readonly problem: string;
}

/** The objects `value` holds as `schema` has them, each asking for something, or what is wrong with it. */
function readObjects<Written extends Omit<AgentTaskDetail, 'caused_by'>>(
  value: unknown,
  schema: z.ZodType<Written[]>
): { readonly objects: Written[] } | Problem {
  // Before the parse: whoever asks may have shown nothing yet but a client id.
  if (
    typeof value !== 'string' ||
    value.length > AGENT_TASK_REQUEST_MAX_BYTES ||
    new TextEncoder().encode(value).length > AGENT_TASK_REQUEST_MAX_BYTES
  )
    return {
      problem: `authorization_details must be given once, in at most ${AGENT_TASK_REQUEST_MAX_BYTES} bytes`,
    };
  let json: unknown;
  try {
    json = JSON.parse(value);
  } catch {
    return { problem: 'authorization_details is not valid JSON' };
  }
  const parsed = schema.safeParse(json);
  if (!parsed.success) return { problem: problemOf(parsed.error.issues[0]) };

  const objects = parsed.data;
  for (const [index, object] of objects.entries()) {
    if (!hasBothRightsOrNone(object))
      return {
        problem: `authorization_details[${index}] must have both locations and actions, or neither`,
      };
    if (Object.keys(object).length === 1)
      return { problem: `authorization_details[${index}] asks for nothing` };
  }
  return { objects };
}

/** What is wrong with objects that do not say one purpose and one task together. */
function wordsProblem(
  details: readonly AgentTaskDetail[]
): Problem | undefined {
  return allTheSame(details.map((detail) => detail.purpose)) &&
    allTheSame(details.map((detail) => detail.task))
    ? undefined
    : {
        problem:
          'authorization_details must have the same purpose and the same task in every object',
      };
}

/**
 * Read the `authorization_details` of an authorization request: what it asks
 * for, or what is wrong with it, for an `error_description`.
 */
export function parseAgentTaskRequest(
  value: unknown
): { readonly asked: AgentTaskRequest } | Problem {
  const read = readObjects(value, requestedSchema);
  if ('problem' in read) return read;
  const { objects } = read;
  const sessionRefs = objects.flatMap(({ session_ref }) => session_ref ?? []);
  if (!allTheSame(sessionRefs))
    return {
      problem:
        'authorization_details must have the same session_ref in every object',
    };

  // What is left once the session_ref is out. An object that held nothing else
  // asked for nothing.
  const details = objects
    .map(({ session_ref: _, ...detail }) => detail)
    .filter((detail) => Object.keys(detail).length > 1);
  return (
    wordsProblem(details) ?? {
      asked: {
        ...(details.length === 0 ? {} : { details }),
        ...(sessionRefs[0] === undefined ? {} : { sessionRef: sessionRefs[0] }),
      },
    }
  );
}

/**
 * Read the `authorization_details` of a token exchange, which name what the new
 * token is to have: the objects, or what is wrong with them, for an
 * `error_description`. Whether the token it is made from holds them is
 * {@link agentTaskHolding}'s to say.
 */
export function parseAgentTaskPart(
  value: unknown
): { readonly details: AgentTaskDetail[] } | Problem {
  const read = readObjects(value, partSchema);
  if ('problem' in read) return read;
  return wordsProblem(read.objects) ?? { details: read.objects };
}

/** Whether `held` has every one of `asked`, as the same string (ADR-014 §5): no prefix, no wildcard. */
export const holdsAll = (
  held: readonly string[],
  asked: readonly string[]
): boolean => asked.every((entry) => held.includes(entry));

/**
 * The object of `held`, the `authorization_details` of one token, that `asked` is
 * a part of: it has every one of its `locations` and every one of its `actions`.
 * `undefined` when there is none.
 *
 * One object holds all of it (ADR-014 §5; rfc9396@rfc9396 §6.1 leaves the
 * comparison to the type). Two are never put together: an action that one allows
 * at its locations would be allowed at the other's. What `asked` says in `purpose`
 * and `task` is its own, and an object without rights is a part of any.
 */
export function agentTaskHolding(
  held: readonly AgentTaskDetail[],
  asked: AgentTaskDetail
): AgentTaskDetail | undefined {
  return held.find(
    ({ locations = [], actions = [] }) =>
      holdsAll(locations, asked.locations ?? []) &&
      holdsAll(actions, asked.actions ?? [])
  );
}
