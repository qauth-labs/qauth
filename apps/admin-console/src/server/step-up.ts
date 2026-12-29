import {
  AdminApiError,
  type AdminClient,
  type AdminOperationId,
  AdminResponseError,
  type AdminResult,
  type AdminSchemas,
  AdminTokenError,
  ApprovalError,
  type FiledApproval,
  isSecurityOperation,
  type OperationRequest,
  type PendingApproval,
} from '@qauth-labs/admin';
import { SessionError } from '@qauth-labs/node';

import { LOGIN_PATH } from './console-auth';

/**
 * THE STEP-UP FUNCTION (#677, ADR-019 Decision 7): one server function that
 * runs a security operation for the signed-in admin, through to its retry.
 *
 * 1. `start` sends the operation. The admin API answers `403
 *    approval_required` for a security operation that has no approval yet:
 *    the admin SDK files the approval of exactly that request, and the
 *    function answers `approval`: the approval page of the realm, which leads
 *    to the ceremony app, and whether a second admin's approval is
 *    recommended or mandatory there. Nothing ran.
 * 2. The admin approves on that page with a passkey; a second admin too
 *    when the realm makes it mandatory.
 * 3. `continue` waits for the decision, then sends the same request again
 *    with `QAuth-Approval`, and the operation runs once.
 *
 * The request waits here, on the server, under the session that filed it:
 * `continue` names the approval alone, so the browser cannot swap the
 * request between the approval and the retry, and another session cannot
 * continue it. A request is kept as long as an approval lives, 5 minutes.
 *
 * A security call whose sign-in is older than 5 minutes is refused `401
 * insufficient_user_authentication`: the function answers `signInAgain`,
 * the sign-in that asks the realm for the passkey again.
 *
 * Before the start, `preview` asks the admin API what a security operation
 * would change, for the diff the page shows before the step-up (#679, #702,
 * ADR-020 §5 criterion 1): only an operation {@link PREVIEW_OPERATIONS} names,
 * through its preview operation, which changes nothing.
 *
 * `start` also runs the few write operations the console's screens make
 * ({@link WRITE_OPERATIONS}, #681, #682, #683, #695, #699, #700, #1505): the admin API answers them at once,
 * with no approval and no fresh sign-in, so they never wait here. Any other
 * operation is refused before anything is sent: the function is no proxy to
 * the admin API.
 *
 * What an operation answers goes to the page that ran it and nowhere else:
 * a copied set-up or reset link (`users.links.copy`, #682) is in the answer
 * once, and no log line of the function carries an answer.
 */

/** How long an approval lives, and a waiting request with it. */
export const APPROVAL_LIFETIME_MS = 5 * 60_000;

/** How long one `continue` waits for the decision before it answers that it still waits. */
export const DECISION_WAIT_MS = 20_000;

/** How often it reads the approval while it waits. */
export const DECISION_POLL_MS = 2_000;

/** The most requests the process keeps waiting for approvals, across sessions. */
const MAX_WAITING = 1_000;

/** The most requests one admin keeps waiting; past it, a start is refused, not another's dropped. */
export const MAX_WAITING_PER_ADMIN = 20;

/**
 * The preview operation of each security operation whose change the admin
 * API previews (#589): the page shows its answer, the diff, before the
 * step-up. Nothing else is previewed, so `preview` is no way to call any
 * other operation of the admin API.
 */
export const PREVIEW_OPERATIONS: Readonly<Record<string, AdminOperationId>> =
  Object.freeze({
    'realms.policies.update': 'realms.policies.preview',
    // A change of a scope of the realm's catalog (#702).
    'scopes.update': 'scopes.preview',
    // A change of a client of the realm (#701).
    'clients.update': 'clients.preview',
    // A change of a resource server of the realm: its review, its scopes, who may ask (#705).
    'resourceServers.update': 'resourceServers.preview',
  });

/**
 * The write operations the console's screens run: an account's invitation,
 * its names and its disablement (#681), a set-up or reset link mailed to
 * the account's own contact address (#682), a new role (#683), which no
 * account holds yet and so asserts nothing in a token, and the end of one of
 * an account's sessions or the revocation of one of its consents (#699), each
 * of which takes one grant of access away, and an action an account's next
 * sign-in asks for, required of it, of every member of a group, or cleared
 * (#700), which adds a duty and takes no protection away, and a secret sealed for a realm policy
 * (`secrets.seal`, #695): the value encrypted for one member of one security operation in the
 * realm, which sets nothing until that operation runs with its own approval, and the end of one
 * session's part in a client or the revocation of one of its refresh families (#701), each of
 * which takes one grant of access away, and a realm disabled or enabled again, and an endpoint
 * host added to a realm or removed (#1505), which need `realms.write`, held by operator-realm
 * admins alone, and change no account, client or key. Each is a write of the admin API
 * (`qauth:admin:write`, no approval), which answers it at once; the function
 * takes these and the security operations, and no other operation.
 */
export const WRITE_OPERATIONS: ReadonlySet<AdminOperationId> =
  new Set<AdminOperationId>([
    'users.create',
    'users.update',
    'users.disable',
    'users.links.send',
    'roles.create',
    'users.sessions.delete',
    'users.consents.delete',
    'users.requiredActions.add',
    'users.requiredActions.delete',
    'groups.requiredActionJobs.create',
    'secrets.seal',
    'clients.sessions.delete',
    'clients.refreshFamilies.delete',
    'realms.disable',
    'realms.enable',
    'realms.hosts.add',
    'realms.hosts.remove',
  ]);

/** The request of an operation, as the browser sends it: what the admin SDK's `call` takes. */
export interface OperationRequestInput {
  readonly path: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, unknown>>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

/** What the browser asks the function. */
export type StepUpInput =
  | {
      readonly action: 'start';
      readonly operation: string;
      readonly request: OperationRequestInput;
      /** Why the admin asks, for the approvers; at most 500 characters. */
      readonly reason?: string;
    }
  | { readonly action: 'continue'; readonly approvalId: string };

/** What the browser asks the function before it starts a security operation: its preview. */
export interface PreviewInput {
  readonly action: 'preview';
  /** The security operation whose change is previewed, such as `realms.policies.update`. */
  readonly operation: string;
  /** Its request: the path and the body the start will send. */
  readonly request: OperationRequestInput;
}

/** What `preview` answers. */
export type PreviewResult =
  | {
      readonly kind: 'preview';
      /** The admin API's preview: each change, its class, and what the save needs, with the ETag the save names. */
      readonly preview: AdminSchemas.AdminChangePreview;
    }
  | Extract<
      StepUpResult,
      { readonly kind: 'refused' | 'signedOut' | 'signInAgain' }
    >;

/** The approval a security operation waits for, as the console shows it. */
export interface ApprovalView {
  readonly approvalId: string;
  /** The approval page on the realm, which leads to the ceremony app. */
  readonly approvalUrl: string;
  /** Whether a second admin's approval is recommended or mandatory (ADR-019 Decision 7). */
  readonly twoAdmin: 'recommended' | 'mandatory';
  readonly approvalsRequired: number;
  /** How many other admins could approve now; `0` is the cue for the single-admin warning. */
  readonly eligibleApprovers: number | null;
  /** What the approvers see the operation as, rendered by the server. */
  readonly title: string | null;
  readonly expiresAt: string;
}

/** What the function answers. */
export type StepUpResult =
  | {
      readonly kind: 'done';
      readonly status: number;
      readonly data: unknown;
      readonly etag?: string;
    }
  | { readonly kind: 'approval'; readonly approval: ApprovalView }
  | {
      readonly kind: 'closed';
      readonly reason:
        | 'denied'
        | 'cancelled'
        | 'expired'
        | 'consumed'
        | 'mismatch'
        | 'unknown';
    }
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string;
      readonly title?: string;
      readonly traceId?: string;
      /**
       * The members of the request the admin API named at fault (a 422's issues), each under its
       * JSON Pointer, when it named any: a realm file's, for one (#707). Its messages name a
       * member, never a value.
       */
      readonly issues?: readonly {
        readonly pointer: string;
        readonly message: string;
      }[];
    }
  | {
      readonly kind: 'signInAgain';
      readonly url: string;
      /** The approval the page continues after the new sign-in, when a retry asked for it. */
      readonly approvalId?: string;
    }
  | { readonly kind: 'signedOut' };

/** A request waiting for its approval. */
interface Waiting {
  /** The admin who filed it: theirs from any session of theirs, so it outlives a fresh sign-in. */
  readonly owner: string;
  readonly operation: AdminOperationId;
  readonly request: OperationRequestInput;
  readonly realmId: string;
  readonly view: ApprovalView;
  readonly until: number;
}

/** Whether `record` is an object of strings alone. */
function isStrings(record: unknown): record is Record<string, string> {
  return (
    typeof record === 'object' &&
    record !== null &&
    !Array.isArray(record) &&
    Object.values(record).every((entry) => typeof entry === 'string')
  );
}

/**
 * A preview request, checked: an operation {@link PREVIEW_OPERATIONS} names,
 * a path with the realm, and a body; `undefined` for anything else.
 */
export function previewInputOf(value: unknown): PreviewInput | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { action, operation, request } = value as Record<string, unknown>;
  if (action !== 'preview' || typeof operation !== 'string') return undefined;
  if (!Object.hasOwn(PREVIEW_OPERATIONS, operation)) return undefined;
  if (typeof request !== 'object' || request === null) return undefined;
  const { path, body } = request as Record<string, unknown>;
  if (!isStrings(path) || typeof path['realmId'] !== 'string') return undefined;
  return {
    action,
    operation,
    request: { path, ...(body === undefined ? {} : { body }) },
  };
}

/** The input the function takes, checked: `undefined` for anything else. */
export function stepUpInputOf(value: unknown): StepUpInput | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const input = value as Record<string, unknown>;
  if (input['action'] === 'continue') {
    const approvalId = input['approvalId'];
    return typeof approvalId === 'string' &&
      /^[0-9A-Za-z-]{1,64}$/.test(approvalId)
      ? { action: 'continue', approvalId }
      : undefined;
  }
  if (input['action'] !== 'start') return undefined;
  const { operation, request, reason } = input;
  if (
    typeof operation !== 'string' ||
    !/^[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+$/.test(operation)
  ) {
    return undefined;
  }
  if (
    reason !== undefined &&
    (typeof reason !== 'string' || reason.length > 500)
  )
    return undefined;
  if (typeof request !== 'object' || request === null) return undefined;
  const { path, query, headers, body } = request as Record<string, unknown>;
  if (!isStrings(path) || typeof path['realmId'] !== 'string') return undefined;
  if (headers !== undefined && !isStrings(headers)) return undefined;
  if (
    query !== undefined &&
    (typeof query !== 'object' || query === null || Array.isArray(query))
  ) {
    return undefined;
  }
  return {
    action: 'start',
    operation,
    request: {
      path,
      ...(query === undefined
        ? {}
        : { query: query as Record<string, unknown> }),
      ...(headers === undefined ? {} : { headers }),
      ...(body === undefined ? {} : { body }),
    },
    ...(reason === undefined ? {} : { reason }),
  };
}

function viewOf(approval: FiledApproval): ApprovalView {
  return {
    approvalId: approval.id,
    approvalUrl: approval.approvalUrl,
    twoAdmin: approval.twoAdmin,
    approvalsRequired: approval.approvalsRequired,
    eligibleApprovers: approval.eligibleApprovers ?? null,
    title: approval.display?.title ?? null,
    expiresAt: approval.expiresAt,
  };
}

/** The words of the admin SDK's own TypeErrors, for a request it refuses to send. */
const REQUEST_ERRORS =
  /is not an operation of the admin API|the (path|query) parameter .+ is|the header .+ is not a string|is no security operation|the approval is an approval id/;

/** The answer to an error the admin SDK or the session threw, or `undefined` when it is no refusal of theirs. */
function refusalOf(error: unknown, returnTo: string): StepUpResult | undefined {
  // The session ended, or its token could not be had: as the pages read it.
  if (error instanceof SessionError || error instanceof AdminTokenError) {
    return { kind: 'signedOut' };
  }
  if (error instanceof AdminResponseError) {
    return { kind: 'refused', status: 502, code: 'bad_response' };
  }
  if (error instanceof ApprovalError) {
    const reason = error.reason === 'timeout' ? 'unknown' : error.reason;
    return { kind: 'closed', reason };
  }
  if (error instanceof AdminApiError) {
    const { status, code, title, traceId } = error;
    if (status === 401 && code === 'insufficient_user_authentication') {
      return {
        kind: 'signInAgain',
        url: `${LOGIN_PATH}?fresh&returnTo=${encodeURIComponent(returnTo)}`,
      };
    }
    // Any other 401: the token is no longer good, as the pages read it.
    if (status === 401) return { kind: 'signedOut' };
    return {
      kind: 'refused',
      status,
      code: code ?? 'unknown',
      ...(title === undefined ? {} : { title }),
      ...(traceId === undefined ? {} : { traceId }),
      ...(status === 422 && error.errors.length > 0
        ? {
            issues: error.errors.map(({ pointer, message }) => ({
              pointer,
              message,
            })),
          }
        : {}),
    };
  }
  return undefined;
}

/** The step-up function of one process: the requests waiting for approvals live in its memory. */
export interface StepUp {
  /**
   * Run `input` with `admin` for the admin `owner` names (their subject).
   * `returnTo` is the console page a new sign-in comes back to.
   */
  run(
    admin: AdminClient,
    owner: string,
    input: StepUpInput,
    returnTo: string
  ): Promise<StepUpResult>;
  /**
   * Ask the admin API what `input`'s operation would change, through its
   * preview operation: nothing runs and nothing waits. `returnTo` as for `run`.
   */
  preview(
    admin: AdminClient,
    input: PreviewInput,
    returnTo: string
  ): Promise<PreviewResult>;
}

export interface StepUpOptions {
  readonly now?: () => number;
  /** How long one `continue` waits for the decision; {@link DECISION_WAIT_MS} by default. */
  readonly waitMs?: number;
  /** How often it reads the approval meanwhile; {@link DECISION_POLL_MS} by default. */
  readonly pollMs?: number;
  /** The most requests one admin keeps waiting; {@link MAX_WAITING_PER_ADMIN} by default. */
  readonly maxWaitingPerAdmin?: number;
}

export function createStepUp(options: StepUpOptions = {}): StepUp {
  const now = options.now ?? Date.now;
  const waitMs = options.waitMs ?? DECISION_WAIT_MS;
  const pollMs = options.pollMs ?? DECISION_POLL_MS;
  const maxPerAdmin = options.maxWaitingPerAdmin ?? MAX_WAITING_PER_ADMIN;
  const waiting = new Map<string, Waiting>();
  // The approvals whose retry is on its way: a second continue meanwhile waits.
  const retrying = new Set<string>();

  /** How many live requests `owner` keeps waiting. */
  function waitingOf(owner: string): number {
    const at = now();
    let count = 0;
    for (const entry of waiting.values()) {
      if (entry.owner === owner && entry.until > at) count += 1;
    }
    return count;
  }

  function keep(approvalId: string, entry: Waiting): void {
    const at = now();
    for (const [id, other] of waiting)
      if (other.until <= at) waiting.delete(id);
    waiting.set(approvalId, entry);
    if (waiting.size > MAX_WAITING) {
      const oldest = waiting.keys().next().value;
      if (oldest !== undefined) waiting.delete(oldest);
    }
  }

  async function start(
    admin: AdminClient,
    owner: string,
    input: Extract<StepUpInput, { action: 'start' }>
  ): Promise<StepUpResult> {
    // The function steps a security operation up, and runs the console's own
    // writes; any other operation is no business of a proxy the page can post to.
    const security = isSecurityOperation(input.operation);
    if (
      !security &&
      !WRITE_OPERATIONS.has(input.operation as AdminOperationId)
    ) {
      return { kind: 'refused', status: 400, code: 'not_a_security_operation' };
    }
    if (security && waitingOf(owner) >= maxPerAdmin) {
      return { kind: 'refused', status: 429, code: 'too_many_waiting' };
    }
    // Either set names operations of the admin API's document alone.
    const operation = input.operation as AdminOperationId;
    let outcome: AdminResult<unknown> | PendingApproval<unknown>;
    try {
      // The operation is the page's: a security operation may wait for its
      // approval, any other answers at once.
      outcome = (await admin.call(
        operation,
        input.request as unknown as OperationRequest<typeof operation>,
        input.reason === undefined ? undefined : { reason: input.reason }
      )) as AdminResult<unknown> | PendingApproval<unknown>;
    } catch (error) {
      // The SDK throws a TypeError of its own for a request it cannot send,
      // before it sends anything: a path or query parameter it refuses, a
      // header that is no string. A network failure is a TypeError too, with
      // other words.
      if (error instanceof TypeError && REQUEST_ERRORS.test(error.message)) {
        return { kind: 'refused', status: 400, code: 'bad_request' };
      }
      // A write files no approval, and the SDK throws the answer that asks one of it: the
      // admin API's document never gives it for a write, so it is no answer the console reads.
      if (
        !security &&
        error instanceof AdminApiError &&
        error.status === 403 &&
        error.code === 'approval_required'
      ) {
        return { kind: 'refused', status: 502, code: 'bad_response' };
      }
      throw error;
    }
    if (outcome.kind === 'done') {
      return {
        kind: 'done',
        status: outcome.status,
        data: outcome.data,
        ...(outcome.etag === undefined ? {} : { etag: outcome.etag }),
      };
    }
    // A write files no approval: an answer that asks for one is not the admin API's.
    if (!security)
      return { kind: 'refused', status: 502, code: 'bad_response' };
    const view = viewOf(outcome.approval as FiledApproval);
    keep(view.approvalId, {
      owner,
      operation,
      request: input.request,
      realmId: input.request.path['realmId'] as string,
      view,
      until: now() + APPROVAL_LIFETIME_MS,
    });
    return { kind: 'approval', approval: view };
  }

  async function resume(
    admin: AdminClient,
    owner: string,
    approvalId: string
  ): Promise<StepUpResult> {
    const entry = waiting.get(approvalId);
    // An approval another admin filed is no business of this one: it reads as
    // unknown, the same as one never filed or long gone.
    if (entry === undefined || entry.owner !== owner || entry.until <= now()) {
      if (entry !== undefined && entry.until <= now())
        waiting.delete(approvalId);
      return { kind: 'closed', reason: 'unknown' };
    }
    if (retrying.has(approvalId))
      return { kind: 'approval', approval: entry.view };
    try {
      await admin.waitForApproval(approvalId, {
        realmId: entry.realmId,
        timeoutMs: waitMs,
        intervalMs: pollMs,
      });
    } catch (error) {
      if (error instanceof ApprovalError && error.reason === 'timeout') {
        return { kind: 'approval', approval: entry.view };
      }
      // Declined, withdrawn, expired or used: gone for good.
      if (error instanceof ApprovalError) waiting.delete(approvalId);
      throw error;
    }
    // Approved: the same request once more, with the approval.
    retrying.add(approvalId);
    try {
      const outcome = await admin.call(
        entry.operation,
        entry.request as unknown as OperationRequest<typeof entry.operation>,
        { approval: approvalId }
      );
      waiting.delete(approvalId);
      if (outcome.kind === 'done') {
        return {
          kind: 'done',
          status: outcome.status,
          data: outcome.data,
          ...(outcome.etag === undefined ? {} : { etag: outcome.etag }),
        };
      }
      return { kind: 'closed', reason: 'mismatch' };
    } catch (error) {
      // A refused retry uses no approval: the request stays, so the page can
      // continue it again while the approval lives, after a fresh sign-in
      // too. One the admin API reads as closed is gone for good.
      if (error instanceof ApprovalError) waiting.delete(approvalId);
      throw error;
    } finally {
      retrying.delete(approvalId);
    }
  }

  async function preview(
    admin: AdminClient,
    input: PreviewInput
  ): Promise<PreviewResult> {
    const operation = PREVIEW_OPERATIONS[input.operation];
    if (operation === undefined) {
      return { kind: 'refused', status: 400, code: 'not_previewable' };
    }
    let outcome: AdminResult<unknown> | PendingApproval<unknown>;
    try {
      outcome = (await admin.call(
        operation,
        input.request as unknown as OperationRequest<typeof operation>
      )) as AdminResult<unknown> | PendingApproval<unknown>;
    } catch (error) {
      if (error instanceof TypeError && REQUEST_ERRORS.test(error.message)) {
        return { kind: 'refused', status: 400, code: 'bad_request' };
      }
      throw error;
    }
    // A preview changes nothing, so the admin API never asks for its approval.
    if (outcome.kind !== 'done')
      return { kind: 'refused', status: 502, code: 'bad_response' };
    return {
      kind: 'preview',
      preview: outcome.data as AdminSchemas.AdminChangePreview,
    };
  }

  return {
    async preview(admin, input, returnTo) {
      try {
        return await preview(admin, input);
      } catch (error) {
        const refusal = refusalOf(error, returnTo);
        if (refusal === undefined) throw error;
        switch (refusal.kind) {
          case 'refused':
          case 'signedOut':
          case 'signInAgain':
            return refusal;
          default:
            // An approval never closes on a preview, which files none.
            return { kind: 'refused', status: 502, code: 'bad_response' };
        }
      }
    },
    async run(admin, owner, input, returnTo) {
      try {
        return input.action === 'start'
          ? await start(admin, owner, input)
          : await resume(admin, owner, input.approvalId);
      } catch (error) {
        const refusal = refusalOf(error, returnTo);
        if (refusal?.kind === 'signInAgain' && input.action === 'continue') {
          return { ...refusal, approvalId: input.approvalId };
        }
        if (refusal !== undefined) return refusal;
        throw error;
      }
    },
  };
}
