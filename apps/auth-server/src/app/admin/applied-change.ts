import { isDeepStrictEqual } from 'node:util';

import {
  eventRequest,
  type JsonObject,
  type JsonValue,
} from '@qauth-labs/shared-events';
import type { FastifyRequest } from 'fastify';

import type { AdminChange, AdminTransaction } from './pipeline';

/**
 * WHAT AN ADMIN CALL CHANGED, AND ITS EVENT (ADR-020 §3, #459, #1841).
 *
 * A handler records its change once (`recordAdminChange`), and the pipeline
 * writes it twice in the call's transaction: as the `admin.change_applied`
 * event, then as the diff of the audit row. Both come from one record, so the
 * event names what the row names and hides what the row hides.
 *
 * An operation is held to it: its definition names what it changes
 * (`changes`), or it stands on {@link OPERATIONS_WITHOUT_CHANGE_EVENT}. A call
 * of an operation that names something, whose handler recorded neither a
 * change nor that nothing changed (`recordUnchanged`), fails and changes
 * nothing.
 */

/**
 * The operations that are no read and write no event of what they do, each
 * with its reason. An operation that is merely missing its event does not
 * belong here.
 */
export const OPERATIONS_WITHOUT_CHANGE_EVENT: ReadonlyMap<string, string> =
  new Map([
    [
      'approvals.create',
      'It asks for an approval and changes nothing it names. The operation that runs on the approval writes its event, with the approvals it ran on.',
    ],
    [
      'approvals.cancel',
      'It withdraws a request that has changed nothing, and now never will.',
    ],
    [
      'secrets.seal',
      'It answers the caller’s own value sealed, and stores nothing.',
    ],
  ]);

/** One changed field, as the event lists it. */
export interface ChangedField {
  /** Where it is in the changed thing: a list of names, each of which may hold a `.`. */
  readonly path: readonly [string, ...string[]];
  /** Its value before; `undefined` when there was none. */
  readonly before?: unknown;
  /** Its value after; `undefined` when there is none any more. */
  readonly after?: unknown;
  /** Set for a field whose values the audit row hides: the event shows neither. */
  readonly hidden?: boolean;
}

/** What a handler may add to the change it records, for its event. */
export interface AdminChangeNotes {
  /**
   * The members that changed although the recorded sides may not differ in
   * them: the record masks them, or leaves them out. The event then lists
   * each as changed, `***` on both sides; the audit row stays as recorded.
   */
  readonly hidden?: readonly string[];
  /**
   * The changed fields, for a record whose sides would bury them: the event's
   * diff is built from these in place of the sides. A record of a list of
   * changes gives each its own path, and one that groups fields under a name
   * such as `password`, which hides all it holds, names them whole.
   */
  readonly fields?: readonly ChangedField[];
  /**
   * Set when an event of the category `admin` the handler wrote itself records
   * only a part or an effect of this change, such as a session that ended with
   * a removed passkey: the change then has its `admin.change_applied` beside
   * it. Without it, the handler's own event stands for the change.
   */
  readonly ownEventsArePartial?: boolean;
}

/** The change of a call, as its handler recorded it. */
export interface RecordedAdminChange extends AdminChangeNotes {
  /** The identifier of the changed thing; the operation's `changes` is its kind. */
  readonly targetId: string;
  /** The thing before and after, with its secret fields annotated: the audit row's diff. */
  readonly change: AdminChange;
}

/** The sides of an event's diff, and the fields to mask in it. */
export interface ChangeEventSides {
  readonly before: JsonObject | null;
  readonly after: JsonObject | null;
  readonly secretFields: readonly (readonly string[])[];
}

/** A recorded value as the audit row stores it: its JSON, a copy. */
const jsonOf = (value: unknown): JsonValue =>
  JSON.parse(JSON.stringify(value)) as JsonValue;

/** A side of a recorded change as the audit row stores it. */
const sideOf = (side: unknown): JsonObject | null =>
  side === null || side === undefined ? null : (jsonOf(side) as JsonObject);

/** The member `name` of `value`, or `undefined`. */
const memberOf = (value: unknown, name: string): JsonValue | undefined =>
  typeof value === 'object' &&
  value !== null &&
  !Array.isArray(value) &&
  Object.hasOwn(value, name)
    ? (value as JsonObject)[name]
    : undefined;

/** Set `value` at `path` in `side`, each name an own member, `__proto__` too. */
function setMember(
  side: JsonObject,
  path: readonly string[],
  value: JsonValue
): void {
  let at = side;
  path.forEach((name, index) => {
    const held = memberOf(at, name);
    const last = index === path.length - 1;
    const member =
      last || held === null || typeof held !== 'object' || Array.isArray(held)
        ? last
          ? value
          : {}
        : held;
    Object.defineProperty(at, name, {
      value: member,
      configurable: true,
      enumerable: true,
      writable: true,
    });
    at = member as JsonObject;
  });
}

/**
 * The event's sides of a recorded change. A field the record hides gets two
 * values that differ and are both masked, so the diff lists it and shows
 * neither.
 */
export function changeEventSides(
  recorded: Pick<RecordedAdminChange, 'change' | 'hidden' | 'fields'>
): ChangeEventSides {
  const { change, annotations } = recorded.change;
  const { fields, hidden = [] } = recorded;
  let before = fields === undefined ? sideOf(change.before) : {};
  let after = fields === undefined ? sideOf(change.after) : {};
  const secretFields: (readonly string[])[] = Object.entries(annotations)
    .filter(([, annotation]) => annotation === 'secret')
    .map(([path]) => path.split('.'));
  const hide = (path: readonly string[]) => {
    before ??= {};
    after ??= {};
    setMember(before, path, 'before');
    setMember(after, path, 'after');
    secretFields.push(path);
  };
  for (const field of fields ?? []) {
    if (field.hidden === true) {
      hide(field.path);
      continue;
    }
    if (field.before !== undefined)
      setMember(before as JsonObject, field.path, jsonOf(field.before));
    if (field.after !== undefined)
      setMember(after as JsonObject, field.path, jsonOf(field.after));
  }
  for (const name of hidden) {
    if (isDeepStrictEqual(memberOf(before, name), memberOf(after, name)))
      hide([name]);
  }
  return { before, after, secretFields };
}

/** Whether the sides differ: a call that recorded the same twice changed nothing. */
export const sidesDiffer = ({ before, after }: ChangeEventSides): boolean =>
  !isDeepStrictEqual(before, after);

/**
 * The approvals a change ran on, as its `admin.change_applied` event shows
 * them. Who made the approver an admin is the account that created its
 * grant; `null` there, the operator CLI or QAuth itself, or an account
 * deleted since, reads as `system`: the record does not tell them apart.
 */
export function adminEventApprovals(request: FastifyRequest) {
  const consumed = request.adminPipeline?.consumedApproval;
  if (consumed === undefined) return [];
  return consumed.approvals.map((given) => ({
    approverId: given.approverId,
    credentialId: given.credentialId,
    approverCreatedBy:
      typeof given.approverCreatedBy === 'string'
        ? { type: 'user' as const, id: given.approverCreatedBy }
        : { type: 'system' as const },
    approvedAt: new Date(given.approvedAt).toISOString(),
  }));
}

/** What an `admin.change_applied` event records of a call. */
export interface ChangeEvent extends Partial<
  Pick<ChangeEventSides, 'secretFields'>
> {
  /** The realm whose chain the event joins. */
  readonly realm: string;
  readonly actor: { readonly type: 'user' | 'client'; readonly id: string };
  /** The operation's id, such as `mappers.create`. */
  readonly operation: string;
  /** What the operation changed: a `snake_case` kind and its identifier. */
  readonly target: { readonly type: string; readonly id: string };
  readonly before: JsonObject | null;
  readonly after: JsonObject | null;
}

/**
 * Write an `admin.change_applied` event of the call in `transaction`, with the
 * call's request (trace id, address, user agent) and the approvals it ran on.
 */
export async function writeChangeEvent(
  request: FastifyRequest,
  transaction: AdminTransaction,
  event: ChangeEvent
): Promise<void> {
  const userAgent = request.headers['user-agent'];
  const requestMember = eventRequest({
    traceId: request.id,
    ip: request.ip,
    userAgent: typeof userAgent === 'string' ? userAgent : undefined,
  });
  await request.server.repositories.events.emitAdminEvent(transaction, {
    ...event,
    approvals: adminEventApprovals(request),
    ...(requestMember === undefined ? {} : { request: requestMember }),
  });
}
