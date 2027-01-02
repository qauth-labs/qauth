import rateLimit from '@fastify/rate-limit';
import type { AdminApproval } from '@qauth-labs/fastify-plugin-db';
import {
  createDpopService,
  type DpopRedisClient,
  type DpopService,
} from '@qauth-labs/fastify-plugin-dpop';
import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import {
  ForbiddenError,
  InvalidDpopProofError,
  JWTExpiredError,
  JWTInvalidError,
  MissingAccessTokenError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { SecurityEffect } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
  RouteHandlerMethod,
  RouteOptions,
} from 'fastify';
import { decodeProtectedHeader } from 'jose';

import { DPOP_SECURITY_SCHEME } from '../api-conventions/family-documents';
import { opHashOf } from '../approvals/op-hash';
import { InsufficientUserAuthenticationError } from '../helpers/account-operation-errors';
import {
  type AdminAuthority,
  adminAuthorityError,
  deploymentRealmIssuerDirectory,
  resolveAdminAuthority,
} from '../helpers/admin-authority';
import {
  type AdminOperation,
  OPERATION_REGISTRY,
  type OperationClass,
  type OperationClassification,
  type OperationRegistry,
} from '../helpers/admin-operations';
import type { PermissionRegistry } from '../helpers/admin-permissions';
import { ADMIN_SCOPES, tokenScopeSet } from '../helpers/admin-scopes';
import {
  ApprovalRequiredError,
  ApprovalUnavailableError,
} from '../helpers/approval-required';
import { verifyResourceRequestProof } from '../helpers/dpop-resource';
import { requireFamilyToken } from '../helpers/family-token';
import {
  FRESH_AUTHENTICATION_MAX_AGE_SECONDS,
  isFreshSignIn,
} from '../helpers/fresh-sign-in';
import { isJtiRevoked } from '../helpers/token-revocation';
import {
  adminOperationsPlugin,
  DEFAULT_ADMIN_RATE_LIMIT,
  requestClassification,
} from '../plugins/admin-operations';
import { intendedStatusCode } from '../plugins/error-handler';
import {
  type AdminChangeNotes,
  changeEventSides,
  OPERATIONS_WITHOUT_CHANGE_EVENT,
  type RecordedAdminChange,
  sidesDiffer,
  writeChangeEvent,
} from './applied-change';
import {
  type CanonicalRequest,
  canonicalRequest,
} from './approvals/canonical-request';
import { eligibleApprovers } from './approvals/eligibility';
import { auditApproval } from './approvals/engine';
import {
  APPROVAL_HEADER,
  approvalIdOf,
  type ApprovalRefusal,
  approvalRefusal,
} from './approvals/gate';
import { isApprovalEngineOperation } from './approvals/operations';
import { callerAccount } from './approvals/standing';
import {
  anApproverWithdrew,
  approvalsFromOthers,
  operationApprovalRequirement,
} from './approvals/two-admin';
import { runsUnattended } from './approvals/unattended';
import {
  type AuthorizedOperation,
  issueAuthorizedOperation,
  retireAuthorizedOperation,
} from './authorized-operation';
import { runInAdminHandler, wroteAdminEvent } from './handler-scope';
import { adminRealmRouteProblem } from './route-placement';
import { secretMemberSchemaProblem } from './secrets/secret-members';
import { prepareIconUpload } from './upstream-providers/provider-icon';

/**
 * THE ADMIN API'S REQUEST PIPELINE (ADR-019 Decision 7, issue #511).
 *
 * Every route of the admin listener sits behind the same stages, in this
 * order. Each stage is a hook of the scope the routes register in, and
 * Fastify runs a scope's hooks in the order they were added, before a
 * route's own:
 *
 * 1. Request id and trace id: the listener's request-id plugin echoes the id
 *    every log line and problem document carries (`trace_id`).
 * 2. Token guard (#509): the admin family's guard, with the keys of the realm
 *    the token's issuer names (see {@link adminTokenStage}). A call without a
 *    valid admin token stops here, before any realm is looked up, so an
 *    unauthenticated caller learns nothing about realms. The listener's
 *    address grants nothing: a call from loopback needs a token too.
 * 3. DPoP check (#520), inside the guard of stage 2: the token comes under
 *    the `DPoP` scheme only, bound to a key (`cnf.jkt`), with a proof made
 *    with that key for this request (see {@link verifyAdminProof}). A Bearer
 *    token is refused. Checked before the ceiling per subject, so a token
 *    taken without its key counts against the caller's address, never
 *    against the subject it names.
 * 4. Realm lookup from the path, `/admin/v1-rc.0/realms/{realmId}/...`. The
 *    listener never routes by host (ADR-019 Decision 1).
 * 5. Authority from grants and scopes (#510, `resolveAdminAuthority`). A
 *    realm outside the caller's grants answers 404 exactly as a realm that
 *    does not exist; the call is logged and NOT written to that realm's audit
 *    chain, so a stranger cannot add rows to it.
 * 6. Classification and permission check (#508, `adminOperationsPlugin`).
 *    An operation that reads state first needs a caller that holds at least
 *    one of its permissions, before the state is read (review of #887).
 * 7. Fresh sign-in and approval gate. A person's request classified
 *    `security` first needs a token whose sign-in (`auth_time`) is at most
 *    `FRESH_AUTHENTICATION_MAX_AGE_SECONDS` old (#959, see
 *    {@link freshSignInGate}); any other answers 401
 *    `insufficient_user_authentication` and never runs. Then it runs only
 *    with the approval its `QAuth-Approval` header names, filed for exactly
 *    this request by this caller, approved and unexpired (#512,
 *    `./approvals`); every other one answers `approval_required` and never
 *    runs. Filing and withdrawing an approval, the engine's own security
 *    operations, pass the approval gate, and so does `users.delete` by a
 *    service account that holds `account-closer` on the realm, where the
 *    realm needs one approval for it (`./approvals/unattended.ts`, #1090).
 * 8. Handler, inside one database transaction (`adminTransaction`), its
 *    answer serialized before the commit. The transaction first takes the
 *    operation's own lock (`lockFirst`, #1836), then consumes the approval: a
 *    call that finds it used meanwhile is refused there, and one that rolls
 *    back leaves it approved. A route's own preHandler hooks run before the
 *    handler, after stage 7, and refuse by throwing, never by answering.
 * 9. The change's `admin.change_applied` event (#1841, {@link writeAppliedChange}),
 *    then the audit append (#448): one row in the target realm's chain. Both
 *    in the handler's transaction; reads have the row alone.
 * 10. Error mapping to problem+json: the listener's error handler.
 *
 * Beside them, three request ceilings, each refused before the realm is
 * read, so a refused call writes no audit row. Two are by client address and
 * count the calls the token guard refuses. Past the first count, a call that
 * presents no DPoP token is refused before the guard. A call that presents one
 * goes on to the guard, so that a valid caller is not held back by others at
 * its address, until the address is past the second count, which counts the
 * refused calls that presented a DPoP token and is ten times as high: past it,
 * such a call is refused before the guard too, whatever its token. The third
 * is by token subject, right after the guard. A
 * route's own early hooks would run before stages 6 and 7, so a route may
 * have none, in its options (`earlyRouteHookProblem`) or added by its module
 * (`refuseEarlyScopeHooks`).
 *
 * Every call that reaches a realm within the caller's grants writes exactly
 * one audit row: a call that succeeds writes `succeeded` in the handler's
 * transaction, with the change the handler recorded and after its answer
 * serialized, so the answer and the row agree; a call refused after
 * that point (a missing permission, a missing approval, a precondition, a
 * request that fails validation) writes `denied`, and one that fails on the
 * server, its handler or commit included, writes `failed`, each in a new
 * transaction and with no diff. A `denied` or `failed` row that cannot be
 * written is logged, not retried, and the call has no row.
 */

/**
 * The OpenAPI security scheme of every admin operation (#520), which the
 * admin document defines: a DPoP-bound access token under the `DPoP`
 * authorization scheme, with a proof in the `DPoP` header (RFC 9449 §7.1).
 */
export const ADMIN_SECURITY_SCHEME = DPOP_SECURITY_SCHEME;

/** The admin audit log, as the database plugin builds it. */
type AdminAuditLog = FastifyInstance['repositories']['adminAuditLog'];

/** The transaction an admin handler runs in. */
export type AdminTransaction = Parameters<AdminAuditLog['appendAdminAudit']>[0];

/** One row of the admin audit log, as the pipeline hands it over. */
type AdminAuditEntry = Parameters<AdminAuditLog['appendAdminAudit']>[1];

/** The change a handler records for its audit row, with its secret fields annotated. */
export type AdminChange = NonNullable<AdminAuditEntry['diff']>;

/** The caller and the realm it acts on, as the authority stage resolved them. */
export type AdminCaller = Extract<AdminAuthority, { allowed: true }>;

/** The approval stage 7 found for a call, which its transaction consumes. */
interface GatedApproval {
  readonly id: string;
  /**
   * The `op_hash` of the call's canonical request, computed with the
   * approval's nonce: the gate found it equal to the stored one, and the
   * transaction consumes the approval only while its row still holds it.
   */
  readonly opHash: Buffer;
}

/** What the pipeline knows of one request, stage by stage. */
export interface AdminPipelineState {
  /** Set by the authority stage: from here on the call has an audit row. */
  authority?: AdminCaller;
  /** The handler's transaction, while the handler runs. */
  transaction?: AdminTransaction;
  /** The change the handler recorded, for its event and the `succeeded` row. */
  change?: RecordedAdminChange;
  /** Set once the handler said that the call changed nothing ({@link recordUnchanged}). */
  unchanged?: true;
  /** The approval the approval gate let the call through on (#512). */
  approval?: GatedApproval;
  /** That approval as the call's transaction consumed it, for the `succeeded` row. */
  consumedApproval?: AdminApproval;
  /**
   * The capability of the approved security operation, while its handler
   * runs (#523, `./authorized-operation.ts`): issued after its approval was
   * consumed, for an operation whose effects a capability-taking write needs.
   */
  authorizedOperation?: AuthorizedOperation;
  /**
   * Whether stage 8 started, from the opening of the handler's transaction:
   * a later failure is `failed`, an earlier refusal `denied`.
   */
  handlerStarted: boolean;
  /** Whether the handler's transaction, and with it the `succeeded` row, committed. */
  committed: boolean;
  /**
   * What the handler asked to run once its transaction commits
   * ({@link afterAdminCommit}); dropped when it rolls back.
   */
  afterCommit?: (() => void)[];
  /**
   * Set once the call owes an audit row: tells {@link AdminCallsInFlight}
   * that it owes none any more, its row written or past writing.
   */
  rowSettled?: () => void;
}

/** How often {@link AdminCallsInFlight.drained} looks again. */
const DRAIN_POLL_MS = 25;

/**
 * The admin calls that owe an audit row (#511): from the authority stage on,
 * until the row is written, in the handler's transaction or after a refusal
 * or failure, or the answer is out. When the server closes, the listener
 * waits for them before the database closes, so a call whose connection it
 * had to close still writes its row.
 */
export class AdminCallsInFlight {
  private readonly calls = new Set<FastifyRequest>();

  /** `request` owes a row from now on, until its state's `rowSettled` runs. */
  open(request: FastifyRequest): void {
    this.calls.add(request);
    pipelineState(request).rowSettled = () => {
      this.calls.delete(request);
    };
  }

  /** How many calls owe a row. */
  get size(): number {
    return this.calls.size;
  }

  /** Resolves `true` once no call owes a row, or `false` after `timeoutMs`. */
  async drained(timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (this.calls.size > 0) {
      if (Date.now() >= deadline) return false;
      await new Promise((resolve) => setTimeout(resolve, DRAIN_POLL_MS));
    }
    return true;
  }
}

/**
 * A schema part of a route, as fastify-type-provider-zod keeps it: a Zod
 * schema, which the approval routes parse a filed request with as the route
 * parses the retried one.
 */
export interface RouteSchemaPart {
  safeParse(
    value: unknown
  ): { success: true; data: unknown } | { success: false; error?: unknown };
}

/**
 * What a route of a security operation binds a value sealed for it to, beside
 * the operation, the member, the realm and the request's path parameters
 * (#984): a string read from the parsed path parameters, such as the package
 * and the type of the installed plugin a configure names, or `undefined` when
 * they name nothing the operation can act on, and no value is sealed or
 * opened for them. `secrets.seal` reads it from the parameters a value is
 * sealed for, and the handler's open from its own request's: a value opens
 * only when both read the same.
 */
export type SealScope = (
  params: Readonly<Record<string, unknown>>
) => string | undefined | Promise<string | undefined>;

/** The route of an admin operation, as the approval routes file a request of it. */
export interface AdminOperationRoute {
  /** Its one method, upper case. */
  readonly method: string;
  readonly url: string;
  readonly params?: RouteSchemaPart;
  readonly querystring?: RouteSchemaPart;
  readonly body?: RouteSchemaPart;
  /** What a value sealed for the operation is bound to, beside its path parameters ({@link SealScope}). */
  readonly sealScope?: SealScope;
}

/** What the routes behind the pipeline know of it. */
export interface AdminApiContext {
  /** The registry the pipeline classifies against. */
  readonly registry: OperationRegistry;
  /** The route that performs `operationId` on this listener, once the routes are registered. */
  routeOf(operationId: string): AdminOperationRoute | undefined;
}

declare module 'fastify' {
  interface FastifyContextConfig {
    /**
     * What a value sealed for the route's operation is bound to, beside the
     * operation, the member, the realm and the path parameters
     * ({@link SealScope}, #984). Only the route of a security operation that
     * declares secret members sets one.
     */
    sealScope?: SealScope;
  }

  interface FastifyInstance {
    /**
     * The admin pipeline's registry and route table (#512), inside the
     * pipeline's scope only: the approval routes file a request of an
     * operation against them.
     */
    adminApi: AdminApiContext;
  }

  interface FastifyRequest {
    /**
     * The admin pipeline's state for this request (#511): `null` until its
     * first stage runs, and on every request outside the admin listener.
     * Read it through {@link requestAdminCaller}, {@link adminTransaction}
     * and {@link recordAdminChange}.
     */
    adminPipeline: AdminPipelineState | null;
  }
}

/**
 * A count of the listener's, made with `createRateLimit`: counts the request
 * against its key, or with `{ increment: false }` only reads the count.
 */
export type AdminRateLimitCheck = ReturnType<
  FastifyInstance['createRateLimit']
>;

/** Options for {@link adminPipeline}. */
export interface AdminPipelineOptions {
  /** The registry routes name their operations in. Defaults to the server's own. */
  readonly registry?: OperationRegistry;
  /**
   * The count, per client address, of every call the token guard refuses.
   * An address past it has a call that presents no DPoP token refused before
   * the guard, and a call the guard refuses answered 429.
   */
  readonly refusalsByAddress: AdminRateLimitCheck;
  /**
   * The count, per client address, of the calls the token guard refuses that
   * present a DPoP token, clearly higher than {@link refusalsByAddress}. An
   * address past it has every call that presents a DPoP token refused before
   * the guard, a valid one included, so the number of made-up tokens the
   * guard checks has an end. The address is the TCP peer, which all callers
   * behind a proxy share, unless ADMIN_API_TRUST_PROXY names that proxy.
   */
  readonly tokenRefusalsByAddress: AdminRateLimitCheck;
  /** The count of calls per token subject, checked right after the token guard. */
  readonly callsBySubject: AdminRateLimitCheck;
  /** Where the pipeline counts the calls that owe an audit row. Its own when unset. */
  readonly calls?: AdminCallsInFlight;
  /** Registers the routes behind the pipeline. */
  readonly routes: (scope: FastifyInstance) => void | Promise<void>;
}

/**
 * The handlers the pipeline made, each running a route's own in the
 * pipeline's transaction ({@link inTransaction}): a route is never wrapped
 * twice, and no module can mark a handler of its own as one. Read at boot
 * only ({@link keepWrapped}): Fastify runs a bound copy of the handler.
 */
const wrappedHandlers = new WeakSet<object>();

/** The pipeline state of `request`, which the first stage created. */
function pipelineState(request: FastifyRequest): AdminPipelineState {
  const state = request.adminPipeline;
  if (state === null || state === undefined) {
    throw new Error('The request has not been through the admin pipeline');
  }
  return state;
}

/**
 * The caller of an admin request and the realm it acts on, as the authority
 * stage resolved them.
 *
 * @throws {Error} outside the admin pipeline, or before its authority stage
 */
export function requestAdminCaller(request: FastifyRequest): AdminCaller {
  const authority = request.adminPipeline?.authority;
  if (authority === undefined) {
    throw new Error(
      'The request has no admin caller: it has not passed the authority stage'
    );
  }
  return authority;
}

/**
 * The actor of an event an admin call records (ADR-019 Decision 8): a person's
 * admin account as the `user` it is, and a service account (#522) as the
 * `client` it signs in with, acting for itself, by its `client_id`. A machine
 * is never recorded as a person signed in.
 */
export function adminEventActor(
  caller: Pick<AdminCaller, 'userId' | 'serviceAccount'>
): {
  readonly type: 'user' | 'client';
  readonly id: string;
} {
  return caller.serviceAccount === null
    ? { type: 'user', id: caller.userId }
    : { type: 'client', id: caller.serviceAccount.clientId };
}

/**
 * The transaction the handler of an admin route runs in. Every write the
 * handler makes goes through it: the audit row commits with them, or neither
 * does.
 *
 * @throws {Error} outside the handler of an admin route
 */
export function adminTransaction(request: FastifyRequest): AdminTransaction {
  const transaction = request.adminPipeline?.transaction;
  if (transaction === undefined) {
    throw new Error(
      'There is no admin transaction outside the handler of an admin route'
    );
  }
  return transaction;
}

/**
 * Run `effect` once the handler's transaction has committed, before the
 * call's answer is sent (#1122): an effect on this process that must follow
 * the change and never precede it, such as dropping what a cache read before
 * the change. It never runs when the transaction rolls back. Effects run in
 * the order they were asked for; one that throws is logged, and the call,
 * whose change has committed, still succeeds.
 *
 * Nothing that leaves the process is made here: an effect outside the
 * database that another party sees goes through a record the transaction
 * writes (an outbox), or is started here as a background task after the
 * commit, as `users.create` starts its invitation mail (#1322): the security
 * operations page's rule allows such an effect "after the commit itself".
 *
 * @throws {Error} outside the handler of an admin route
 */
export function afterAdminCommit(
  request: FastifyRequest,
  effect: () => void
): void {
  const state = request.adminPipeline;
  if (
    state === null ||
    state === undefined ||
    state.transaction === undefined
  ) {
    throw new Error(
      'There is no admin transaction outside the handler of an admin route'
    );
  }
  (state.afterCommit ??= []).push(effect);
}

/** Run what the handler asked for once its transaction committed ({@link afterAdminCommit}). */
function runAfterCommit(
  request: FastifyRequest,
  state: AdminPipelineState
): void {
  const effects = state.afterCommit ?? [];
  state.afterCommit = undefined;
  for (const effect of effects) {
    try {
      effect();
    } catch (error) {
      request.log.error(
        { err: error },
        'An effect after an admin call committed failed'
      );
    }
  }
}

/**
 * The effects whose writes take an {@link AuthorizedOperation}: an approved
 * security operation that names one is issued the capability.
 * `issue-for-other`: an act-chain token for an admin who acts for a user
 * (`mintActChainToken`, #523). `key-custody`: a rotation or a retirement of a
 * realm's key, which the key library runs only under an approval of exactly
 * that change (`approvedKeyRotation`, `approvedKeyRetirement`, #1510).
 */
const CAPABILITY_EFFECTS: readonly SecurityEffect[] = Object.freeze([
  'issue-for-other',
  'key-custody',
]);

/**
 * The capability of the approved security operation whose handler runs
 * (#523): what a write that only such an operation may make, such as
 * `mintActChainToken`, takes as its first argument. It works while the handler
 * runs, and for one write.
 *
 * @throws {Error} outside the handler of an admin route, or for an operation
 *   that was issued none: not a security operation consumed on an approval, or
 *   one whose effects no such write needs
 */
export function requestAuthorizedOperation(
  request: FastifyRequest
): AuthorizedOperation {
  const state = request.adminPipeline;
  if (
    state?.transaction === undefined ||
    state.authorizedOperation === undefined
  ) {
    throw new Error(
      'There is no approved operation outside the handler of a security operation run on its approval'
    );
  }
  return state.authorizedOperation;
}

/** The capability of the call's operation, or none (#523): see {@link CAPABILITY_EFFECTS}. */
function authorizedOperationOf(
  request: FastifyRequest,
  caller: AdminCaller,
  transaction: AdminTransaction,
  consumed: AdminApproval
): AuthorizedOperation | undefined {
  const classification = requestClassification(request);
  if (
    classification.class !== 'security' ||
    !classification.effects.some((effect) =>
      CAPABILITY_EFFECTS.includes(effect)
    )
  ) {
    return undefined;
  }
  const token = request.jwtPayload;
  const jkt = token?.cnf?.jkt;
  if (
    typeof token?.iss !== 'string' ||
    typeof token.clientId !== 'string' ||
    typeof jkt !== 'string'
  ) {
    // The token guard admitted a DPoP-bound admin token: one without its
    // issuer, client or key is the server's error, never the caller's.
    throw new Error(
      'The admin token of an approved operation names no issuer, client or key'
    );
  }
  return issueAuthorizedOperation({
    request,
    transaction,
    caller,
    operationId: classification.operationId,
    effects: classification.effects,
    permissions: classification.permissions,
    approvalId: consumed.id,
    adminToken: { issuer: token.iss, clientId: token.clientId, jkt },
    params: request.params,
    body: request.body,
  });
}

/** The state of the call whose handler runs, for what the handler records of it. */
function recordingState(request: FastifyRequest): AdminPipelineState {
  const state = request.adminPipeline;
  if (state?.transaction === undefined) {
    throw new Error(
      'An admin change is recorded only inside the handler of an admin route'
    );
  }
  return state;
}

/**
 * Record the change the handler made, for its `admin.change_applied` event and
 * its audit row: the resource's state before and after, with the annotations
 * that name its secret fields. Both mask them before they store the diff. One
 * change per call. Two sides that are the same change nothing: the row keeps
 * them, and no event is written.
 *
 * @param request - the call
 * @param targetId - the identifier of the changed thing, whose kind the
 *   operation's definition names (`changes`)
 * @param change - the thing before and after the change
 * @param notes - what the sides do not show of it
 * @throws {Error} outside the handler of an admin route, or when a change is
 *   already recorded
 */
export function recordAdminChange(
  request: FastifyRequest,
  targetId: string,
  change: AdminChange,
  notes: AdminChangeNotes = {}
): void {
  const state = recordingState(request);
  if (state.change !== undefined) {
    throw new Error(
      'An admin call records one change: its audit row holds one diff'
    );
  }
  state.change = { ...notes, targetId, change };
}

/**
 * Record that the call changed nothing: it asked for what already is, or
 * names a thing the realm does not hold. It writes no event. A handler that
 * also records a change to show in the audit row what was asked says with it
 * that the difference between the sides is none of the realm's.
 *
 * @throws {Error} outside the handler of an admin route
 */
export function recordUnchanged(request: FastifyRequest): void {
  recordingState(request).unchanged = true;
}

/**
 * The description of every refusal of the token guard. Whether a token names
 * no realm's issuer, fails the keys of the realm it names, or fails a later
 * check, the answer reads the same, so it says nothing about realms. Each
 * refusal keeps its kind: no credential, an expired token, an invalid one.
 */
const ADMIN_TOKEN_REFUSAL =
  'The request carries no admin access token this listener accepts';

/** The longest issuer the guard looks up: far longer than any realm's URL. */
const MAX_ISSUER_LENGTH = 2048;

/** C0 controls and DEL: no realm's issuer holds one, and Postgres refuses `\u0000`. */
// eslint-disable-next-line no-control-regex -- matching control characters is the entire purpose of this pattern
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/u;

/**
 * The issuer a token names, read before its signature is checked: only to
 * find the realm whose keys then verify it. A token that does not decode, or
 * names no issuer, or one no realm could have, is refused as any invalid
 * token is, before the lookup.
 */
function unverifiedIssuer(request: FastifyRequest, token: string): string {
  let issuer: unknown;
  try {
    issuer = request.server.jwtUtils.decodeTokenUnsafe(token).iss;
  } catch {
    throw new JWTInvalidError('Access token is not valid');
  }
  if (typeof issuer !== 'string' || issuer.length === 0) {
    throw new JWTInvalidError('Access token lacks an issuer');
  }
  if (issuer.length > MAX_ISSUER_LENGTH || CONTROL_CHARACTERS.test(issuer)) {
    throw new JWTInvalidError(
      'Access token issuer is not one a realm could have'
    );
  }
  return issuer;
}

/**
 * `error` with {@link ADMIN_TOKEN_REFUSAL} as its description, when it is a
 * refusal of the token; any other error, such as a database failure, as it is.
 */
function uniformTokenRefusal(error: unknown): unknown {
  if (error instanceof MissingAccessTokenError) {
    return new MissingAccessTokenError(ADMIN_TOKEN_REFUSAL);
  }
  if (error instanceof JWTExpiredError)
    return new JWTExpiredError(ADMIN_TOKEN_REFUSAL);
  if (error instanceof JWTInvalidError)
    return new JWTInvalidError(ADMIN_TOKEN_REFUSAL);
  return error;
}

/**
 * How far an admin call's DPoP proof `iat` may be from the server's clock, in
 * seconds, either way (#520). The replay store keeps a used proof for longer
 * than twice this window, so it cannot pass again while its `iat` would.
 */
export const ADMIN_DPOP_IAT_WINDOW_SECONDS = 60;

/**
 * The admin listener's own DPoP service (#520): the shared verifier over the
 * server's Redis, as `source.dpop` is, whose proofs must name
 * ADMIN_API_BASE_URL followed by the request's path in `htu`, never the
 * realm's issuer and never a URL built from the request, within
 * {@link ADMIN_DPOP_IAT_WINDOW_SECONDS}. Used proofs go to the store the
 * public listener's go to, so a proof is used once wherever it is shown.
 *
 * @throws Error when DPOP_ENABLED is off on this process (`source.dpop` is
 *   null) or ADMIN_API_BASE_URL is unset: the listener refuses to start, as
 *   the environment schema does.
 */
export function adminDpopService(
  source: FastifyInstance,
  baseUrl: string | undefined
): DpopService {
  if (source.dpop === null || source.dpop === undefined) {
    throw new Error(
      'The admin listener needs DPOP_ENABLED=true: every admin call carries a DPoP-bound admin token (#520)'
    );
  }
  if (baseUrl === undefined) {
    throw new Error(
      "The admin listener needs ADMIN_API_BASE_URL, the URL every admin call's DPoP proof names (#520)"
    );
  }
  return createDpopService(source.redis as unknown as DpopRedisClient, {
    baseUrl,
    algorithms: source.dpop.algorithms,
    iatWindowSeconds: ADMIN_DPOP_IAT_WINDOW_SECONDS,
  });
}

/**
 * Stage 3, the DPoP check (#520): the family guard's `requireDpop`, after the
 * token verified and before its family's and subject's rules.
 *
 * `request.server.dpop` is the admin listener's own DPoP service (see
 * `installAdminApi`), whose base URL is ADMIN_API_BASE_URL. So the proof must
 * be for this request's method (`htm`) and for that base URL followed by the
 * request's path (`htu`), never a URL built from the request; its `iat`
 * within 60 seconds of the server's clock; its `ath` the hash of the token;
 * its key the one `cnf.jkt` names; and its `jti` unused, recorded in Redis
 * for longer than twice that window. A proof under another key refuses the
 * token (`invalid_token`); any other refusal is `invalid_dpop_proof`, both
 * 401 with a `DPoP` challenge.
 */
async function verifyAdminProof(
  request: FastifyRequest,
  token: string,
  claims: JWTPayload
): Promise<void> {
  await verifyResourceRequestProof(request.server, request, token, claims);
}

/**
 * The admin family's guard: an admin acts as itself, so its token names a
 * user, and it is DPoP-bound (#520).
 */
const adminFamilyGuard = requireFamilyToken('admin', {
  subjects: ['user'],
  requireDpop: verifyAdminProof,
});

/**
 * Stage 2, the token guard. The listener has no host to pick a realm by, and
 * every realm signs its tokens with its own keys under its own issuer (#491).
 * So the realm whose keys verify the token is the one its `iss` names: an
 * enabled realm whose stored issuer it is. The request's realm is that realm
 * while the admin family's guard runs, which then checks the signature with
 * its keys, its issuer, its expiry and revocation, `typ`, the admin audience
 * alone, no `act`, and an enabled account of that realm as the subject.
 *
 * The token comes under the `DPoP` scheme only, with its proof (stage 3,
 * {@link verifyAdminProof}). A token under the `Bearer` scheme is refused
 * before it is read, as an invalid token (#520): 401 with a `DPoP` challenge
 * whose error is `invalid_token`.
 *
 * A call with no token, or a token that fails any of these, gets 401 here,
 * whatever its network position, and before any realm of the path is read,
 * with one description ({@link ADMIN_TOKEN_REFUSAL}).
 */
async function adminTokenStage(
  request: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  request.adminPipeline = { handlerStarted: false, committed: false };
  try {
    const credential = request.server.jwtUtils.extractCredentialFromHeader(
      request.headers.authorization
    );
    if (credential === null) {
      throw new MissingAccessTokenError(
        'Missing or malformed Authorization header'
      );
    }
    if (credential.scheme !== 'DPoP') {
      throw new JWTInvalidError(
        'The admin API takes a DPoP-bound access token only'
      );
    }
    const issuer = unverifiedIssuer(request, credential.token);
    const issuerRealm = await deploymentRealmIssuerDirectory(
      request.server
    ).realmForIssuer(issuer);
    if (
      issuerRealm === undefined ||
      !issuerRealm.enabled ||
      issuerRealm.issuer === null
    ) {
      throw new JWTInvalidError('Access token issuer is not accepted here');
    }
    request.realm = issuerRealm;
    await adminFamilyGuard(request, reply);
  } catch (error) {
    throw uniformTokenRefusal(error);
  }
}

/**
 * Whether `error` is a refusal of the token guard: no credential, a token
 * refused, or its DPoP proof refused.
 */
function isTokenRefusal(error: unknown): boolean {
  return (
    error instanceof MissingAccessTokenError ||
    error instanceof JWTInvalidError ||
    error instanceof JWTExpiredError ||
    error instanceof InvalidDpopProofError
  );
}

/** Whether `request` presents a token under the one scheme the token guard takes, `DPoP`. */
function presentsDpopToken(request: FastifyRequest): boolean {
  const credential = request.server.jwtUtils.extractCredentialFromHeader(
    request.headers.authorization
  );
  return credential?.scheme === 'DPoP';
}

/** Answer 429, with `Retry-After`, for a ceiling's count. */
function tooManyRequests(
  reply: FastifyReply,
  count: { ttlInSeconds: number }
): never {
  reply.header('retry-after', String(count.ttlInSeconds));
  throw new TooManyRequestsError();
}

/** Stage 4: the realm the request acts on, from its path. */
function targetRealmIdOf(request: FastifyRequest): string {
  const realmId = (request.params as { realmId?: unknown } | undefined)
    ?.realmId;
  if (typeof realmId !== 'string') {
    // The boot check keeps every route under the realm prefix.
    throw new Error(
      `${request.method} ${request.routeOptions.url ?? ''} names no realm`
    );
  }
  return realmId;
}

/**
 * Stages 4 and 5: the realm from the path, and what the caller may do there.
 * A realm outside the grants is refused like a realm that does not exist, and
 * logged with the caller, not written to that realm's chain. From here on the
 * request's realm is the realm it acts on, and neither it nor the caller can
 * be changed.
 */
async function adminAuthorityStage(request: FastifyRequest): Promise<void> {
  const state = pipelineState(request);
  const caller = await resolvedCaller(request);
  Object.defineProperty(request, 'realm', {
    value: caller.targetRealm,
    enumerable: true,
    writable: false,
    configurable: false,
  });
  state.authority = caller;
}

/**
 * Whether the key that signed the call's token, verified by the token guard,
 * is still not denied (#551). `false` when this node's copy of the denylist is
 * not current, and for a token that names no key, which no admin token does.
 */
function signingKeyStands(request: FastifyRequest): boolean {
  const denylist = request.server.keyDenylist ?? null;
  if (denylist === null) return true;
  const credential = request.server.jwtUtils.extractCredentialFromHeader(
    request.headers.authorization
  );
  const kid =
    credential === null
      ? undefined
      : decodeProtectedHeader(credential.token).kid;
  const { issuerRealm } = requestAdminCaller(request);
  return (
    kid !== undefined &&
    denylist.isCurrent() &&
    !denylist.isDenied(issuerRealm.id, kid)
  );
}

/**
 * Stages 4 and 5 again, once the body of a call that may change something is
 * in: a body can take as long to arrive as its sender likes, and the caller's
 * account, its client and its grants are the ones that hold when the call is
 * judged, not when it was opened. So is its token: one that expired or was
 * revoked meanwhile, or whose signing key was retired in an emergency
 * ({@link signingKeyStands}), is refused as the token guard refuses it. Its DPoP proof
 * is single use and was spent there, so it is not checked again. A read has
 * no body to wait for.
 */
async function adminAuthorityAgain(request: FastifyRequest): Promise<void> {
  if (request.method === 'GET' || request.method === 'HEAD') return;
  const claims = request.jwtPayload;
  if (claims?.exp === undefined || claims.exp * 1000 <= Date.now()) {
    throw new JWTExpiredError(ADMIN_TOKEN_REFUSAL);
  }
  if (
    !signingKeyStands(request) ||
    (await isJtiRevoked(request.server, claims.jti))
  ) {
    throw new JWTInvalidError(ADMIN_TOKEN_REFUSAL);
  }
  pipelineState(request).authority = await resolvedCaller(request);
}

/** The caller of `request`, resolved from its token's claims as the database stands now. */
async function resolvedCaller(request: FastifyRequest) {
  const targetRealmId = targetRealmIdOf(request);
  const claims = request.jwtPayload;
  if (claims?.iss === undefined) {
    throw new Error('The admin token guard set no claims');
  }
  const authority = await resolveAdminAuthority(request.server, {
    iss: claims.iss,
    sub: claims.sub,
    iat: claims.iat,
    scopes: claims.scope,
    targetRealmId,
    // A service account acts only through its own client (#522).
    clientId: claims.clientId,
  });
  if (!authority.allowed) {
    if (authority.refusal === 'realm_not_found') {
      request.log.warn(
        {
          adminCaller: { issuer: claims.iss, subject: claims.sub },
          realmId: targetRealmId,
        },
        "An admin call named a realm outside the caller's grants: refused, and not written to that realm's audit chain"
      );
    }
    throw adminAuthorityError(authority.refusal, targetRealmId);
  }
  return Object.freeze(authority);
}

/**
 * Stage 6's check: the caller holds every permission the classification
 * names. The effective permissions are the grants' roles intersected with the
 * token's scopes. When the roles hold every missing permission, only the
 * token's scopes withhold them: the 403 carries the `insufficient_scope`
 * challenge naming the scopes a wider token needs (RFC 6750 §3.1). When a
 * role lacks one, no token would pass, and the challenge names no scope.
 */
function authorizeAdminRequest(
  request: FastifyRequest,
  classification: OperationClassification,
  permissions: PermissionRegistry
) {
  const caller = requestAdminCaller(request);
  const missing = classification.permissions.filter(
    (id) => !caller.permissions.has(id)
  );
  if (missing.length === 0) return;
  const granted = tokenScopeSet(request.jwtPayload?.scope ?? '');
  const scopes = missing.every((id) => caller.rolePermissions.has(id))
    ? [
        ...new Set(
          missing
            .map((id) => permissions.get(id)?.class)
            .filter((permissionClass) => permissionClass !== undefined)
            .map((permissionClass) => ADMIN_SCOPES[permissionClass])
            .filter((scope) => !granted.has(scope))
        ),
      ]
    : [];
  throw new ForbiddenError(
    'The caller lacks a permission this admin operation needs',
    scopes.length > 0 ? { requiredScope: scopes } : {}
  );
}

/**
 * Stage 6's check before an operation's state is read (review of #887): the
 * caller holds at least one of the permissions the operation declares. A
 * caller that holds none could need nothing of it, so its state is never read
 * for that caller: neither whether the realm's policies would take a patch,
 * nor anything a failed read would say. The full check
 * ({@link authorizeAdminRequest}) follows the classification. When the roles
 * hold a declared permission, only the token's scopes withhold it, and the
 * 403 names the scope a wider token needs.
 */
function preauthorizeAdminRequest(
  request: FastifyRequest,
  operation: AdminOperation,
  permissions: PermissionRegistry
) {
  const caller = requestAdminCaller(request);
  if (operation.permissions.some((id) => caller.permissions.has(id))) return;
  const granted = tokenScopeSet(request.jwtPayload?.scope ?? '');
  const scopes = [
    ...new Set(
      operation.permissions
        .filter((id) => caller.rolePermissions.has(id))
        .map((id) => permissions.get(id)?.class)
        .filter((permissionClass) => permissionClass !== undefined)
        .map((permissionClass) => ADMIN_SCOPES[permissionClass])
        .filter((scope) => !granted.has(scope))
    ),
  ];
  throw new ForbiddenError(
    'The caller lacks a permission this admin operation needs',
    scopes.length > 0 ? { requiredScope: scopes } : {}
  );
}

/**
 * Whether `request` is a call of the approval engine's own `approvals.create`
 * or `approvals.cancel` on the very route that performs it
 * ({@link AdminApiContext.routeOf}): another route that names one of them,
 * such as a HEAD route, is gated as any security operation.
 */
function isApprovalEngineRoute(
  request: FastifyRequest,
  registry: OperationRegistry,
  operationId: string
): boolean {
  if (!isApprovalEngineOperation(registry.get(operationId))) return false;
  const route = request.server.adminApi.routeOf(operationId);
  return (
    route !== undefined &&
    route.method === request.method.toUpperCase() &&
    route.url === request.routeOptions.url
  );
}

/** What a call whose `QAuth-Approval` names no approval of this call is told. */
const APPROVAL_REFUSED =
  'The approval named in QAuth-Approval does not approve this call: it is not approved yet, was used, cancelled or denied, has expired, or was filed for another request';

/** The refusal of the approval a call names, logged with its reason. */
function refusedApproval(
  request: FastifyRequest,
  operationId: string,
  approvalId: string | null,
  reason: ApprovalRefusal
): ApprovalRequiredError {
  request.log.info(
    { operation: operationId, approvalId, reason },
    'The approval gate refused the approval a security operation named'
  );
  return new ApprovalRequiredError(APPROVAL_REFUSED);
}

/**
 * Whether the sign-in behind a person's admin token counts as fresh at `now`
 * (#959): its `auth_time` at most {@link FRESH_AUTHENTICATION_MAX_AGE_SECONDS}
 * old and not ahead of the server's clock beyond the leeway
 * (`isFreshSignIn`). A token that names no sign-in, or carries an act chain
 * (RFC 8693 `act`), never counts as fresh.
 */
export function adminSignInIsFresh(
  claims: Pick<JWTPayload, 'authTime' | 'act'> | undefined,
  now: number
): boolean {
  if (claims === undefined) return false;
  if (claims.act !== undefined && claims.act !== null) return false;
  return isFreshSignIn(claims.authTime, now);
}

/**
 * Stage 7's first check, the fresh sign-in (#959, ADR-019 Decision 7). A
 * request classified `security`, the approval engine's own filing and
 * withdrawing included, runs only on a token whose sign-in is fresh: its
 * `auth_time` at most {@link FRESH_AUTHENTICATION_MAX_AGE_SECONDS} old, the
 * window the account API gives its own sensitive changes (`isFreshSignIn`).
 * Any other gets the RFC 9470 §3 challenge, 401
 * `insufficient_user_authentication` with `max_age="300"`: the client sends
 * the admin to the authorization endpoint for a new sign-in and repeats the
 * call with the new token. A refused call consumes no approval, so the same
 * approval still serves the repeated call while it is unexpired.
 *
 * It reads the token alone, never the client that obtained it or its consent:
 * a token refreshed from an old sign-in keeps that sign-in's `auth_time`, and
 * a token that says nothing of its sign-in, or carries an act chain (RFC 8693
 * `act`, which the token guard refuses before), never counts as fresh.
 *
 * A service account has no sign-in: it gets its token through
 * `client_credentials` with its key, and runs a security operation only on a
 * human admin's fresh approval, which ADR-019 Decision 7 has stand in for its
 * own, or unattended where the operator gave it `account-closer` (#1090). The
 * authority stage tells it apart from the database (`kind`), never from the
 * token, so this check passes it. The passkey approval for each operation
 * (ADR-014 §14, #623) comes on top of this check, at the approval gate.
 */
function freshSignInGate() {
  return async function adminFreshSignInGate(
    request: FastifyRequest
  ): Promise<void> {
    const classification = requestClassification(request);
    if (classification.class !== 'security') return;
    if (requestAdminCaller(request).kind === 'service_account') return;
    if (adminSignInIsFresh(request.jwtPayload, Date.now())) return;
    request.log.info(
      {
        operation: classification.operationId,
        maxAge: FRESH_AUTHENTICATION_MAX_AGE_SECONDS,
      },
      'A security operation was refused: the sign-in behind the token is not fresh'
    );
    throw new InsufficientUserAuthenticationError(
      FRESH_AUTHENTICATION_MAX_AGE_SECONDS
    );
  };
}

/**
 * Stage 7, the approval gate (ADR-019 Decision 7, #512). A request classified
 * `security` runs only with a fresh approval bound to it: the one its
 * `QAuth-Approval` header names, in the realm it acts on, whose `op_hash`
 * is the one this call's canonical request hashes to with the approval's
 * nonce (the same operation, method, path parameters, query, body, realm and
 * requester, and for an operation that reads state the same version of it),
 * approved and unexpired. Any other answers `approval_required`. For an
 * operation that reads state, a call after the state moved runs on no
 * approval filed before (#902): one whose `If-Match` names the version filed
 * against is answered 412 before this stage, and one that names the new
 * version, or `*`, is a changed request.
 * The operation's transaction then consumes it ({@link inTransaction}).
 *
 * `approvals.create` and `approvals.cancel` are classified `security` by the
 * operation they name, and pass: an approval is not needed to ask for one.
 * A call that names no approval passes too where {@link runsUnattended}
 * says it runs unattended: `users.delete` by a service account the operator
 * gave `account-closer` on the realm (#1090).
 */
function approvalGate(registry: OperationRegistry) {
  return async function adminApprovalGate(
    request: FastifyRequest
  ): Promise<void> {
    const classification = requestClassification(request);
    if (classification.class !== 'security') return;
    if (isApprovalEngineRoute(request, registry, classification.operationId))
      return;
    const { operationId } = classification;
    const caller = requestAdminCaller(request);
    // What this request needs on its realm as it stands (the two-admin rule,
    // #521): an approval filed for fewer approvals does not approve it.
    const operation = registry.get(operationId);
    if (operation === undefined)
      throw new Error(`${operationId} is not a registered operation`);
    const { approvalsRequired } = await operationApprovalRequirement(
      request.server,
      {
        operation,
        realm: caller.targetRealm,
        body: request.body,
        effects: classification.effects,
      }
    );
    const header = request.headers[APPROVAL_HEADER];
    if (header === undefined) {
      // A service account the operator gave `account-closer` on this realm
      // deletes its accounts with no approval, while the realm needs one for
      // the request: the two-admin rule still binds it (#1090).
      if (runsUnattended(caller, operationId, approvalsRequired)) {
        request.log.info(
          {
            operation: operationId,
            serviceAccount: caller.serviceAccount?.name,
          },
          'A service account runs a security operation with no approval, under its grant on the realm'
        );
        return;
      }
      // Where the request needs another admin's approval and none could
      // give it, the call fails closed with what it is waiting for: the
      // same check as the filing's.
      const requester = callerAccount(caller);
      const fromOthers = approvalsFromOthers(approvalsRequired, requester.kind);
      if (fromOthers > 0) {
        const { total } = await eligibleApprovers(request.server, {
          targetRealm: caller.targetRealm,
          requester,
          callerRealm: caller.issuerRealm,
          operationId,
          // The gate runs before the operation's transaction opens: there is
          // none to read in, and the operation's own consume re-checks the
          // approval it was given.
          tx: undefined,
        });
        if (fromOthers > total) throw new ApprovalUnavailableError();
      }
      throw new ApprovalRequiredError();
    }

    const approvalId = approvalIdOf(header);
    if (approvalId === null)
      throw refusedApproval(request, operationId, null, 'malformed-header');
    let canonical: CanonicalRequest;
    try {
      canonical = canonicalRequest({
        operationId,
        method: request.method,
        params: request.params,
        query: request.query,
        body: request.body,
        realmId: caller.targetRealm.id,
        requester: callerAccount(caller),
        // The approval was filed against this version of the state: the
        // values its approver saw replaced are the ones this call replaces.
        stateVersion: classification.stateVersion,
      });
    } catch {
      throw refusedApproval(
        request,
        operationId,
        approvalId,
        'uncanonical-request'
      );
    }
    const approval = await request.server.repositories.adminApprovals.findById(
      caller.targetRealm.id,
      approvalId
    );
    const refusal = approvalRefusal(
      approval,
      canonical,
      Date.now(),
      approvalsRequired
    );
    if (approval === undefined || refusal !== null) {
      throw refusedApproval(
        request,
        operationId,
        approvalId,
        refusal ?? 'not-found'
      );
    }
    pipelineState(request).approval = {
      id: approvalId,
      opHash: opHashOf(canonical, approval.nonce),
    };
  };
}

/** The operation a row records: the request's classification, or the route's operation as declared. */
function auditedOperation(
  request: FastifyRequest,
  registry: OperationRegistry
): {
  operationId: string;
  operationClass: OperationClass;
  effects: readonly string[];
} {
  const classification = request.adminOperation;
  if (classification !== undefined && classification !== null) {
    return {
      operationId: classification.operationId,
      operationClass: classification.class,
      effects: classification.effects,
    };
  }
  const id = request.routeOptions.config.operation;
  const operation = typeof id === 'string' ? registry.get(id) : undefined;
  if (operation === undefined) {
    throw new Error(
      `${request.method} ${request.routeOptions.url ?? ''} has no admin operation`
    );
  }
  return {
    operationId: operation.id,
    operationClass: operation.class,
    effects: operation.effects,
  };
}

/**
 * What a `succeeded` row records of the approval its call consumed (#512):
 * the approvals the operation ran on, and the approval's `op_hash`, the
 * digest its factor's challenges were bound to. Nothing for any other row.
 */
function auditedApproval(
  request: FastifyRequest,
  outcome: AdminAuditEntry['outcome']
): Pick<AdminAuditEntry, 'approvals' | 'requestDigest'> {
  const consumed = request.adminPipeline?.consumedApproval;
  if (outcome !== 'succeeded' || consumed === undefined) {
    return { approvals: [], requestDigest: null };
  }
  return {
    approvals: consumed.approvals.map(auditApproval),
    requestDigest: consumed.opHash,
  };
}

/** The audit row of `request`, with `outcome`. */
function auditEntry(
  request: FastifyRequest,
  registry: OperationRegistry,
  caller: AdminCaller,
  outcome: AdminAuditEntry['outcome'],
  change: AdminChange | undefined
): AdminAuditEntry {
  return {
    realmId: caller.targetRealm.id,
    // The guard admits only a user as the subject: a person's admin account,
    // or a service account's (#522), named by its user id as its approvals'
    // requester is.
    actorKind:
      caller.kind === 'service_account' ? 'service_account' : 'human_admin',
    actorId: caller.userId,
    actorRealmId: caller.issuerRealm.id,
    // The admin family refuses a delegated token.
    actChain: null,
    ...auditedOperation(request, registry),
    outcome,
    diff: change ?? null,
    ...auditedApproval(request, outcome),
    traceId: request.id,
  };
}

/** What a handler or a route's own preHandler that tries to answer is refused with. */
const SEND_REFUSAL =
  'An admin handler answers by returning its body, and a preHandler refuses by throwing, never by sending or hijacking the reply: the answer would leave before its change and audit row commit';

/** The reply methods that would answer from inside the handler, before the commit. */
const ANSWERING_METHODS = ['send', 'hijack'] as const;

/**
 * Make `reply.send()` and `reply.hijack()`, and so `reply.redirect()`, throw
 * until {@link allowAnswering}: an answer sent by the route's own code would
 * leave before its change and audit row commit, and Fastify runs no `onError`
 * hook once a reply is out.
 */
function refuseAnswering(reply: FastifyReply): void {
  for (const method of ANSWERING_METHODS) {
    Object.defineProperty(reply, method, {
      configurable: true,
      value: () => {
        throw new Error(SEND_REFUSAL);
      },
    });
  }
}

/** Undo {@link refuseAnswering}. */
function allowAnswering(reply: FastifyReply): void {
  for (const method of ANSWERING_METHODS) Reflect.deleteProperty(reply, method);
}

/** Refused all the same: an answer written to the raw response, around the reply, even only its head. */
function assertNothingAnswered(reply: FastifyReply): void {
  if (reply.sent || reply.raw.headersSent) throw new Error(SEND_REFUSAL);
}

/** A preHandler hook of a route, in either of the forms Fastify takes. */
type RoutePreHandler = (
  this: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  done: (error?: unknown) => void
) => unknown;

/** The route preHandlers the pipeline made, each running one of a route's own. */
const wrappedPreHandlers = new WeakSet<object>();

/**
 * A route's own preHandler, run so that it cannot answer: it refuses by
 * throwing, and the error goes through `onError`, which writes the call's
 * audit row. A hook that sends or hijacks the reply fails the call instead.
 */
function refusingPreHandler(hook: RoutePreHandler) {
  const wrapped = async function adminRoutePreHandler(
    this: FastifyInstance,
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    refuseAnswering(reply);
    try {
      await new Promise<void>((resolve, reject) => {
        const done = (error?: unknown) => (error ? reject(error) : resolve());
        const result = hook.call(this, request, reply, done);
        if (result !== null && typeof result === 'object' && 'then' in result) {
          (result as PromiseLike<unknown>).then(() => resolve(), reject);
        }
      });
    } finally {
      allowAnswering(reply);
    }
    assertNothingAnswered(reply);
  };
  wrappedPreHandlers.add(wrapped);
  return wrapped;
}

/** Whether `body` is one Fastify sends as it is, with no serializer: none, text, bytes or a stream. */
function sentAsItIs(body: unknown): boolean {
  return (
    body === undefined ||
    typeof body === 'string' ||
    Buffer.isBuffer(body) ||
    (body !== null &&
      typeof body === 'object' &&
      typeof (body as { pipe?: unknown }).pipe === 'function')
  );
}

/**
 * The answer of a handler that returned `body`: serialized here, as Fastify
 * would serialize it after the handler, with the route's response schema for
 * the status the reply has, so a body the schema refuses fails inside the
 * transaction. A body Fastify sends as it is, or one under a content type
 * that is not JSON, is left as it is.
 */
function prepareAnswer(
  reply: FastifyReply,
  body: unknown
): { readonly serialized: string } | { readonly body: unknown } {
  const contentType = reply.getHeader('content-type');
  if (
    sentAsItIs(body) ||
    (contentType !== undefined && !String(contentType).includes('json'))
  ) {
    return { body };
  }
  const serialized = reply.serialize(body);
  return {
    serialized:
      typeof serialized === 'string'
        ? serialized
        : new TextDecoder().decode(serialized),
  };
}

/**
 * Stage 9's first half: the `admin.change_applied` event of what the handler
 * changed (ADR-020 §3, #1841), before the audit row, so every transaction
 * takes the locks of the two chains in one order, and after every row the
 * handler locked: a handler that writes an admin event itself writes it last
 * for the same reason. None for a call that changed
 * nothing, for one whose handler wrote an event of the category `admin` for
 * the change itself, and for an operation that
 * {@link OPERATIONS_WITHOUT_CHANGE_EVENT} lists.
 *
 * @throws {Error} when the handler of an operation that changes something
 *   recorded neither a change nor that it made none, and when it recorded a
 *   change of a kind its definition does not name: the call fails, and its
 *   change rolls back, instead of leaving no event
 */
async function writeAppliedChange(
  request: FastifyRequest,
  registry: OperationRegistry,
  caller: AdminCaller,
  transaction: AdminTransaction,
  state: AdminPipelineState
): Promise<void> {
  if (state.unchanged === true) return;
  const { operationId } = requestClassification(request);
  const kind = registry.get(operationId)?.changes;
  const recorded = state.change;
  const wroteOwn = wroteAdminEvent(transaction);
  if (recorded === undefined) {
    if (kind === undefined || wroteOwn) return;
    throw new Error(
      `${operationId} recorded neither what it changed (recordAdminChange) nor that it changed nothing (recordUnchanged)`
    );
  }
  if (wroteOwn && recorded.ownEventsArePartial !== true) return;
  if (kind === undefined) {
    if (OPERATIONS_WITHOUT_CHANGE_EVENT.has(operationId)) return;
    throw new Error(
      `${operationId} recorded a change, and its definition does not name what it changes (changes)`
    );
  }
  const sides = changeEventSides(recorded);
  if (!sidesDiffer(sides)) return;
  await writeChangeEvent(request, transaction, {
    realm: caller.targetRealm.id,
    actor: adminEventActor(caller),
    operation: operationId,
    target: { type: kind, id: recorded.targetId },
    ...sides,
  });
}

/**
 * Stages 8 and 9: run `handler` inside one transaction, serialize its answer,
 * then write the event of its change ({@link writeAppliedChange}) and append
 * the `succeeded` row in it once the handler returns. The handler
 * answers by returning its body. While it runs, `reply.send()` and
 * `reply.hijack()` throw ({@link refuseAnswering}). A body its response
 * schema refuses fails the call before the commit, so the change rolls back
 * and the call is `failed`: the answer and the row always agree. The answer
 * is sent after the commit, and after what the handler asked to run once it
 * committed ({@link afterAdminCommit}). The handler runs in the scope of its
 * transaction, where the admin listener's repositories refuse a call that
 * does not pass it ({@link runInAdminHandler}).
 */
function inTransaction(
  handler: RouteHandlerMethod,
  registry: OperationRegistry
) {
  const wrapped = async function adminTransactionStage(
    this: FastifyInstance,
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<unknown> {
    const state = pipelineState(request);
    const caller = requestAdminCaller(request);
    let answer: { readonly serialized: string } | { readonly body: unknown };
    try {
      answer = await request.server.db.transaction(async (tx) => {
        // The approval stage 7 checked, consumed in the operation's own
        // transaction: the call that finds it used or withdrawn meanwhile is
        // refused, and an operation that rolls back leaves it approved.
        const gated = state.approval;
        if (gated !== undefined) {
          const { operationId } = requestClassification(request);
          // Before the approval's row, which another operation may need while
          // it holds this lock.
          await registry.get(operationId)?.lockFirst?.(request, tx);
          const consumed =
            await request.server.repositories.adminApprovals.consume(
              caller.targetRealm.id,
              gated.id,
              { opHash: gated.opHash, now: Date.now() },
              tx
            );
          if (consumed === undefined) {
            throw refusedApproval(
              request,
              operationId,
              gated.id,
              'used-meanwhile'
            );
          }
          // Each approval still counts only while its passkey is registered,
          // and another admin's only while that admin could give it: the
          // refusal rolls the consumption back.
          if (
            await anApproverWithdrew(
              request.server,
              consumed,
              caller.targetRealm,
              operationId,
              tx
            )
          ) {
            throw refusedApproval(
              request,
              operationId,
              gated.id,
              'approver-withdrawn'
            );
          }
          state.consumedApproval = consumed;
        }
        // From here on a failure is the server's: the call was authorized
        // and approved. One that fails before, the transaction's opening
        // included, fails on the server too (5xx) or is refused.
        state.handlerStarted = true;
        state.transaction = tx;
        // The approved operation's capability (#523), for this handler alone.
        state.authorizedOperation =
          state.consumedApproval === undefined
            ? undefined
            : authorizedOperationOf(
                request,
                caller,
                tx,
                state.consumedApproval
              );
        refuseAnswering(reply);
        let result: unknown;
        try {
          // In its transaction's scope: a repository call that does not pass
          // it throws (`./handler-scope.ts`).
          result = await runInAdminHandler(tx, () =>
            handler.call(this, request, reply)
          );
        } finally {
          allowAnswering(reply);
          state.transaction = undefined;
          if (state.authorizedOperation !== undefined) {
            retireAuthorizedOperation(state.authorizedOperation);
            state.authorizedOperation = undefined;
          }
        }
        assertNothingAnswered(reply);
        const prepared = prepareAnswer(reply, result);
        await writeAppliedChange(request, registry, caller, tx, state);
        await request.server.repositories.adminAuditLog.appendAdminAudit(
          tx,
          auditEntry(
            request,
            registry,
            caller,
            'succeeded',
            state.change?.change
          )
        );
        return prepared;
      });
    } catch (error) {
      // Rolled back: nothing the handler asked to run after a commit runs.
      state.afterCommit = undefined;
      // A reply already out runs no `onError` hook: its row is written here.
      // One whose head alone went out still runs it, and is written there.
      if (reply.sent) await auditRefusal(request, registry, true);
      throw error;
    }
    state.committed = true;
    state.rowSettled?.();
    runAfterCommit(request, state);
    if ('serialized' in answer) {
      if (!reply.hasHeader('content-type'))
        reply.type('application/json; charset=utf-8');
      return reply.send(answer.serialized);
    }
    if (answer.body === undefined) return reply.send();
    return answer.body;
  };
  wrappedHandlers.add(wrapped);
  return wrapped;
}

/**
 * The audit row of a call refused or failed after the authority stage:
 * `failed` once stage 8 started or when the server failed (`serverFailure`,
 * a 5xx answer), `denied` for a refusal before. Written in a new
 * transaction, with no diff: the handler's own rolled back. A call that never
 * reached a realm within the caller's grants writes nothing; a call whose
 * transaction already committed has its row.
 */
async function auditRefusal(
  request: FastifyRequest,
  registry: OperationRegistry,
  serverFailure: boolean
): Promise<void> {
  const state = request.adminPipeline;
  if (state === null || state.authority === undefined || state.committed)
    return;
  const caller = state.authority;
  const outcome = state.handlerStarted || serverFailure ? 'failed' : 'denied';
  try {
    const entry = auditEntry(request, registry, caller, outcome, undefined);
    await request.server.db.transaction(async (tx) => {
      await request.server.repositories.adminAuditLog.appendAdminAudit(
        tx,
        entry
      );
    });
  } catch (error) {
    request.log.error(
      { err: error, outcome, realmId: caller.targetRealm.id },
      'The audit row of a refused or failed admin call could not be written'
    );
  } finally {
    state.rowSettled?.();
  }
}

/**
 * The hooks of a route's own that run before the permission check and the
 * approval gate: a route's `onRequest`, `preParsing` and `preValidation`
 * hooks run after the scope's hooks of the same kind, but before its
 * `preHandler` hooks, where those two stages are. An admin route may not have
 * them: no code of an operation runs before the caller is authorized for it.
 */
const EARLY_ROUTE_HOOKS = ['onRequest', 'preParsing', 'preValidation'] as const;

/** Why `route` has a hook of its own that would run before authorization, or `undefined`. */
function earlyRouteHookProblem(route: RouteOptions): string | undefined {
  const early = EARLY_ROUTE_HOOKS.filter((name) => {
    const hooks: unknown = route[name];
    return Array.isArray(hooks)
      ? hooks.length > 0
      : hooks !== undefined && hooks !== null;
  });
  if (early.length === 0) return undefined;
  const methods = Array.isArray(route.method)
    ? route.method.join(',')
    : route.method;
  return `${methods} ${route.url} has its own ${early.join(', ')} hook, which would run before the admin pipeline authorizes the caller; use a preHandler hook or the handler`;
}

/**
 * Refuse, from now on, every {@link EARLY_ROUTE_HOOKS} hook added to `scope`
 * with `addHook`: a scope's hooks of those kinds run before its `preHandler`
 * hooks, where stages 6 and 7 are, whoever adds them. A `preHandler` hook a
 * route module adds runs as a route's own does ({@link refusingPreHandler}):
 * it refuses by throwing, never by answering. A scope registered in `scope`
 * inherits its `addHook` (Fastify makes it with `Object.create`), and a
 * plugin wrapped in `fastify-plugin` adds to the scope it is registered in,
 * so both reach every route module behind the pipeline.
 */
function refuseEarlyScopeHooks(scope: FastifyInstance): void {
  // oxlint-disable-next-line typescript/unbound-method -- applied below to the scope it is called on
  const addHook = scope.addHook;
  Object.defineProperty(scope, 'addHook', {
    value: function addAdminScopeHook(
      this: FastifyInstance,
      name: unknown,
      ...rest: unknown[]
    ) {
      if ((EARLY_ROUTE_HOOKS as readonly unknown[]).includes(name)) {
        throw new Error(
          `An admin route module adds an ${String(name)} hook, which would run before the admin pipeline authorizes the caller; use a preHandler hook or the handler`
        );
      }
      const [hook, ...after] = rest;
      return name === 'preHandler' && typeof hook === 'function'
        ? Reflect.apply(addHook, this, [
            name,
            refusingPreHandler(hook as RoutePreHandler),
            ...after,
          ])
        : Reflect.apply(addHook, this, [name, ...rest]);
    },
  });
}

/** The schema parts of a route the approval routes parse a filed request with. */
const FILED_PARTS = ['params', 'querystring', 'body'] as const;

const isSchemaPart = (value: unknown): value is RouteSchemaPart =>
  typeof value === 'object' &&
  value !== null &&
  typeof (value as { safeParse?: unknown }).safeParse === 'function';

/** The methods Fastify reads no body for, and refuses a body schema on. Every other carries one. */
const BODYLESS_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'TRACE']);

/**
 * The names of the path parameters in a route's URL: each `:name`, and `*`
 * for a wildcard. `::` is a literal colon, not a parameter.
 */
function urlParameterNames(url: string): string[] {
  const path = url.replaceAll('::', '');
  const names = [...path.matchAll(/:([A-Za-z0-9_]+)/g)].flatMap(([, name]) =>
    name === undefined ? [] : [name]
  );
  return path.includes('*') ? [...names, '*'] : names;
}

/** The keys a Zod object schema names, or `undefined` for a schema that is not an object. */
function shapeKeys(schema: RouteSchemaPart): ReadonlySet<string> | undefined {
  const shape = (schema as { shape?: unknown }).shape;
  return typeof shape === 'object' && shape !== null
    ? new Set(Object.keys(shape))
    : undefined;
}

/**
 * A route's schema part `name`. Fastify takes `query` for `querystring`, but
 * folds it in only after the `onRoute` hooks have run, so both are read.
 */
function schemaPart(
  schema: Record<string, unknown>,
  name: (typeof FILED_PARTS)[number]
): unknown {
  return name === 'querystring'
    ? (schema['querystring'] ?? schema['query'])
    : schema[name];
}

/**
 * Why `route` cannot serve its operation, or `undefined`, recording it in
 * `routes` when it can. A route that names no registered operation is the
 * classification stage's to refuse.
 *
 * - A security operation, but the approval engine's own, needs what an
 *   approval of it needs: a renderer (`render`), so an approver sees what it
 *   approves; one method; and Zod schemas, so a filed request is parsed as
 *   the retried one is and the approval binds what the handler reads: an
 *   object schema for its path parameters, which always hold the realm,
 *   naming every parameter of its URL; one for its body under every method
 *   that carries one (all but GET, HEAD and TRACE); and one for its query
 *   where it has one. Its body schema holds each secret member its
 *   definition declares (`secretMembers`) to the sealed-value schema, so a
 *   secret never reaches the request an approval binds in the clear (#984).
 * - Only such an operation's route binds a sealed value to more than its
 *   operation, member, realm and path parameters (`config.sealScope`).
 * - An operation is served by one route. A HEAD route, which Fastify adds
 *   beside a GET route on a listener that exposes them (the admin listener
 *   does not), is checked as any route but is never the operation's route:
 *   no approval is filed against it, and the approval gate lets the engine's
 *   own operations through only on their own routes.
 */
function operationRouteProblem(
  route: RouteOptions,
  registry: OperationRegistry,
  routes: Map<string, AdminOperationRoute>
): string | undefined {
  const id = route.config?.operation;
  const operation = typeof id === 'string' ? registry.get(id) : undefined;
  if (operation === undefined) return undefined;
  const methods = [route.method]
    .flat()
    .map((method) => String(method).toUpperCase());
  const [method] = methods;
  const where = `${methods.join(',')} ${route.url}`;
  if (method === undefined)
    return `${where} performs ${operation.id} under no method`;
  const schema = (route.schema ?? {}) as Record<string, unknown>;
  if (operation.class === 'security' && !isApprovalEngineOperation(operation)) {
    if (operation.render === undefined) {
      return `${where} performs the security operation ${operation.id}, which has no renderer (render): an approver must see the operation it approves (#512)`;
    }
    if (methods.length !== 1) {
      return `${where} performs the security operation ${operation.id} under several methods; an approval binds one`;
    }
    const params = schema['params'];
    if (!isSchemaPart(params)) {
      return `${where}: the security operation ${operation.id} has no Zod params schema, so a filed request cannot be parsed as the route parses it`;
    }
    for (const part of FILED_PARTS) {
      const value = schemaPart(schema, part);
      if (value !== undefined && !isSchemaPart(value)) {
        return `${where}: the ${part} schema of the security operation ${operation.id} is not a Zod schema, so a filed request cannot be parsed as the route parses it`;
      }
    }
    const named = shapeKeys(params);
    const unnamed = urlParameterNames(route.url).filter(
      (name) => !named?.has(name)
    );
    if (named === undefined || unnamed.length > 0) {
      return `${where}: the params schema of the security operation ${operation.id} is not a Zod object naming every path parameter (${unnamed.join(', ') || 'none named'}), so an approval would not bind what its handler reads`;
    }
    if (
      !BODYLESS_METHODS.has(method) &&
      schemaPart(schema, 'body') === undefined
    ) {
      return `${where}: the security operation ${operation.id} has no Zod body schema, so its handler would read a body no schema parsed`;
    }
    // An approval keeps a digest of the request that a copy of the approvals
    // table can test a guessed body against: a secret reaches it only sealed.
    for (const member of operation.secretMembers ?? []) {
      const problem = secretMemberSchemaProblem(
        schemaPart(schema, 'body'),
        member
      );
      if (problem !== undefined) {
        return `${where}: the security operation ${operation.id} declares the secret member ${member}, but ${problem}; a secret member takes only a value sealed with secrets.seal (#984)`;
      }
    }
  }
  const sealScope: unknown = route.config?.sealScope;
  if (sealScope !== undefined) {
    if (typeof sealScope !== 'function') {
      return `${where}: sealScope is a function of the path parameters`;
    }
    if (
      operation.class !== 'security' ||
      (operation.secretMembers ?? []).length === 0
    ) {
      return `${where}: only the route of a security operation that declares secret members binds a sealed value (sealScope), and ${operation.id} declares none`;
    }
  }
  if (methods.length === 1 && methods[0] === 'HEAD') return undefined;
  const taken = routes.get(operation.id);
  if (taken !== undefined) {
    return `${where} performs ${operation.id}, which ${taken.method} ${taken.url} already performs: an operation has one route`;
  }
  const part = (name: (typeof FILED_PARTS)[number]) => {
    const value = schemaPart(schema, name);
    return isSchemaPart(value) ? { [name]: value } : {};
  };
  routes.set(operation.id, {
    method,
    url: route.url,
    ...part('params'),
    ...part('querystring'),
    ...part('body'),
    ...(typeof sealScope === 'function'
      ? { sealScope: sealScope as SealScope }
      : {}),
  });
  return undefined;
}

/** `hooks`, each a route preHandler the pipeline made ({@link refusingPreHandler}), in place. */
function wrapPreHandlers(hooks: unknown[]): unknown[] {
  hooks.forEach((hook, index) => {
    if (!wrappedPreHandlers.has(hook as object)) {
      hooks[index] = refusingPreHandler(hook as RoutePreHandler);
    }
  });
  return hooks;
}

/**
 * Make `route`'s handler and preHandlers the pipeline's, for good: each
 * becomes an accessor of the route's options that wraps whatever is
 * assigned to it. Fastify reads `handler` and the hooks from these options
 * once every `onRoute` hook has run, so a later hook, such as one of a scope
 * registered behind the pipeline, that puts the route's own handler back, or
 * assigns or pushes a preHandler, gets it wrapped all the same. Fastify binds
 * the handler it reads, so nothing can check at request time which handler
 * runs: it is made sure of here.
 */
function keepWrapped(route: RouteOptions, registry: OperationRegistry): void {
  let handler = route.handler;
  const wrapHandler = (value: RouteHandlerMethod) =>
    wrappedHandlers.has(value)
      ? value
      : (inTransaction(value, registry) as RouteHandlerMethod);
  handler = wrapHandler(handler);
  Object.defineProperty(route, 'handler', {
    configurable: true,
    enumerable: true,
    get: () => handler,
    set: (value: RouteHandlerMethod) => {
      handler = wrapHandler(value);
    },
  });

  // Kept as one array, wrapped in place whenever it is read, so a hook a
  // later `onRoute` hook pushes onto it is wrapped too.
  let preHandlers: unknown[] | undefined =
    route.preHandler === undefined || route.preHandler === null
      ? undefined
      : [route.preHandler].flat();
  Object.defineProperty(route, 'preHandler', {
    configurable: true,
    enumerable: true,
    get: () =>
      preHandlers === undefined ? undefined : wrapPreHandlers(preHandlers),
    set: (value: unknown) => {
      preHandlers =
        value === undefined || value === null ? undefined : [value].flat();
    },
  });
}

/**
 * The admin pipeline: its stages as hooks of an encapsulated scope, then the
 * routes `options.routes` registers in it. Register it on the admin listener,
 * after the request id and the listener's `@fastify/rate-limit`, whose
 * counts it takes, and before any other route: the classification stage
 * refuses to load on an instance that already has one.
 */
export async function adminPipeline(
  fastify: FastifyInstance,
  options: AdminPipelineOptions
): Promise<void> {
  const registry = options.registry ?? OPERATION_REGISTRY;
  const calls = options.calls ?? new AdminCallsInFlight();

  fastify.decorateRequest('adminPipeline', null);

  const operationRoutes = new Map<string, AdminOperationRoute>();
  fastify.decorate('adminApi', {
    registry,
    routeOf: (operationId: string) => operationRoutes.get(operationId),
  } satisfies AdminApiContext);

  // At boot: every route acts on a realm named in its path, runs its
  // handler in the pipeline's transaction, and its own preHandlers so that
  // they refuse by throwing. A security operation's route renders it for its
  // approver, and is the one route of its operation.
  fastify.addHook('onRoute', (route) => {
    const problem =
      adminRealmRouteProblem(route) ??
      earlyRouteHookProblem(route) ??
      operationRouteProblem(route, registry, operationRoutes);
    if (problem !== undefined) throw new Error(problem);
    keepWrapped(route, registry);
  });

  // Every route behind the pipeline authorizes, so none runs without a
  // request ceiling. The listener registers `@fastify/rate-limit` before the
  // pipeline, for its counts by address and by subject, and keeps it. A
  // scope without one gets the classification stage's default here, as
  // `adminOperationsPlugin` would give it, and ahead of the stages, where
  // CodeQL's `js/missing-rate-limiting` can see it: it cannot follow the
  // listener's registration into this plugin. After the `onRoute` check
  // above, so the check sees each route before the limit adds its hook.
  if (!fastify.hasDecorator('rateLimit')) {
    await fastify.register(rateLimit, {
      global: true,
      max: DEFAULT_ADMIN_RATE_LIMIT.max,
      timeWindow: DEFAULT_ADMIN_RATE_LIMIT.timeWindow,
    });
  }

  const { refusalsByAddress, tokenRefusalsByAddress, callsBySubject } = options;
  // The two ceilings per address, before stage 2. They count only the calls
  // the token guard refuses. A call that presents no DPoP token, a Bearer
  // token included, is refused here once its address is past the first count.
  // A call with one is held to the second count alone, ten times as high: a
  // caller with a valid token is held back by the refusals of others at its
  // address only once they sent that many refused DPoP tokens, each of which
  // the guard had to check.
  fastify.addHook('onRequest', async (request, reply) => {
    const refusals = presentsDpopToken(request)
      ? tokenRefusalsByAddress
      : refusalsByAddress;
    const count = await refusals(request, { increment: false });
    if (!count.isAllowed && count.remaining === 0)
      tooManyRequests(reply, count);
  });
  // Stages 2 and 3. Each refusal counts against the address, one of a DPoP
  // token in both counts, and past the first count the answer is 429.
  fastify.addHook('onRequest', async (request, reply) => {
    try {
      await adminTokenStage(request, reply);
    } catch (error) {
      if (isTokenRefusal(error)) {
        if (presentsDpopToken(request)) await tokenRefusalsByAddress(request);
        const count = await refusalsByAddress(request);
        if (!count.isAllowed && count.isExceeded) tooManyRequests(reply, count);
      }
      throw error;
    }
  });
  // The ceiling per subject, which needs the subject.
  fastify.addHook('onRequest', async (request, reply) => {
    const count = await callsBySubject(request);
    if (!count.isAllowed && count.isExceeded) tooManyRequests(reply, count);
  });
  // Stages 4 and 5. Before the body is read, so a caller with no grant on the
  // realm never has its body parsed.
  fastify.addHook('onRequest', adminAuthorityStage);
  // From here on the call owes its audit row.
  fastify.addHook('onRequest', async (request) => {
    calls.open(request);
  });

  // Stage 9's other half: a call refused or failed after stage 5, recorded
  // `failed` when it answers a 5xx, as the error handler will answer it.
  fastify.addHook('onError', async (request, _reply, error) => {
    await auditRefusal(request, registry, intendedStatusCode(error) >= 500);
  });
  // An answer out: its row is written, or the call wrote none.
  fastify.addHook('onResponse', async (request) => {
    request.adminPipeline?.rowSettled?.();
  });

  // Before a body's schema, which checks the icon it uploads.
  fastify.addHook('preValidation', async (request) => {
    await prepareIconUpload(
      requestAdminCaller(request).targetRealm.id,
      request.body
    );
  });

  // Stages 4 and 5 once more, with the body in and before anything is judged.
  fastify.addHook('preHandler', adminAuthorityAgain);

  // Stage 6.
  await fastify.register(adminOperationsPlugin, {
    registry,
    authorize: (request, classification) =>
      authorizeAdminRequest(request, classification, registry.permissions),
    preauthorize: (request, operation) =>
      preauthorizeAdminRequest(request, operation, registry.permissions),
  });

  // Stage 7, after stage 6's `preHandler`: the fresh sign-in, then the
  // approval.
  fastify.addHook('preHandler', freshSignInGate());
  fastify.addHook('preHandler', approvalGate(registry));

  // The stages are in place: no route module may add a hook that would run
  // before stages 6 and 7.
  refuseEarlyScopeHooks(fastify);

  await options.routes(fastify);
}
