import type { AdminOperations } from '../generated/admin-api.js';

/**
 * The types the generated operations and the hand-written layer share. The
 * generated module (`generated/admin-api.ts`) gives each operation its request
 * and its data; these say what a call takes beside them and what it answers.
 */

/** The id of an operation of the admin API, such as `realms.list`. */
export type AdminOperationId = keyof AdminOperations;

/** What an operation takes: its path, query and header parameters, and its body. */
export type OperationRequest<K extends AdminOperationId> =
  AdminOperations[K]['request'];

/** The body of an operation's successful answer (`undefined` for one with none, such as 204). */
export type OperationData<K extends AdminOperationId> =
  AdminOperations[K]['data'];

/** An approval, as `approvals.get` answers it. */
export type Approval = OperationData<'approvals.get'>;

/** An approval as filing it answers it (`approvals.create`): the approval, and who could give it. */
export type FiledApproval = OperationData<'approvals.create'>;

/** The part of `fetch` the client uses. */
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

/** Options of one call. */
export interface CallInit {
  /** Aborts the call. */
  readonly signal?: AbortSignal;
}

/** Options of one call of a security operation. */
export interface SecurityCallInit extends CallInit {
  /**
   * The id of an approval given for exactly this request: sent as the
   * `QAuth-Approval` header. Left out, the first call files one when the API
   * answers that the operation waits for an approval.
   */
  readonly approval?: string;
  /**
   * Why the request is made, filed with its approval: the approver sees it as
   * quoted text beside the operation. At most 500 characters.
   */
  readonly reason?: string;
}

/** A successful answer of the admin API. */
export interface AdminResult<T> {
  readonly kind: 'done';
  /** The HTTP status, a 2xx the document declares. */
  readonly status: number;
  /** The body, as the document types it; `undefined` for an answer with none. */
  readonly data: T;
  /** The `ETag` header, which an update names in `If-Match`. */
  readonly etag: string | undefined;
}

/**
 * The answer of a security operation that waits for a human approval: the
 * API answered `403 approval_required`, and the client filed an approval for
 * exactly that request (`approvals.create`), or the approval it named is
 * still pending. Nothing ran.
 *
 * A human admin approves it at `approval.approvalUrl`. Wait for that with
 * `waitForApproval`, then send the request again with {@link retry}.
 */
export interface PendingApproval<T> {
  readonly kind: 'pendingApproval';
  /** The operation that waits. */
  readonly operationId: AdminOperationId;
  /** The approval, pending: its id, its page (`approvalUrl`) and when it expires. */
  readonly approval: Approval | FiledApproval;
  /**
   * Send the same request again, with this approval in `QAuth-Approval`.
   * Once the approval is approved, the operation runs and this answers its
   * result; while it is pending, it answers a `pendingApproval` again.
   *
   * @throws ApprovalError when the approval was declined, withdrawn, used or
   *   expired, or approves another request
   */
  retry(init?: CallInit): Promise<AdminResult<T> | PendingApproval<T>>;
}

/** What calling operation `K` answers: a security operation may answer a pending approval. */
export type OperationOutcome<K extends AdminOperationId> =
  AdminOperations[K]['security'] extends true
    ? AdminResult<OperationData<K>> | PendingApproval<OperationData<K>>
    : AdminResult<OperationData<K>>;

/** Calls one operation by its id. */
export type OperationCaller = <K extends AdminOperationId>(
  id: K,
  request: OperationRequest<K>,
  init?: SecurityCallInit
) => Promise<OperationOutcome<K>>;

/** What the operation table (`OPERATIONS`) says about one operation. */
export interface OperationInfo {
  readonly method: string;
  readonly path: string;
  /** The names of its path parameters, `realmId` among them. */
  readonly pathParameters: readonly string[];
  /** The pattern each path parameter must match, where the document gives one. */
  readonly pathPatterns: Readonly<Record<string, string>>;
  /** The names of its query parameters. */
  readonly query: readonly string[];
  /** The names of its header parameters, such as `if-match`. */
  readonly headers: readonly string[];
  /** The media type of its request body, if it takes one. */
  readonly bodyMediaType: string | undefined;
  /** Whether it is a security operation, which may need an approval. */
  readonly security: boolean;
  readonly deprecated: boolean;
  /** Its successful statuses. */
  readonly success: readonly number[];
  /** The successful statuses whose answer has no body, such as 204. */
  readonly empty: readonly number[];
}
