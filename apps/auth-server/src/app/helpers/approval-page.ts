import { ForbiddenError, NotFoundError } from '@qauth-labs/shared-errors';
import {
  APPROVAL_STATUS_PATH,
  isTraceId,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { resolveRpId } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { ApprovalRenderError, storedDisplay } from '../admin/approvals/display';
import {
  type ApprovalDecision,
  ApprovalNotVerifiedError,
  approvalTheApproverMayRead,
  completeApproval,
  denyApproval,
  startApproval,
} from '../admin/approvals/engine';
import type {
  ApprovalChallenge,
  ApprovalFactor,
} from '../admin/approvals/factor';
import { shownStatus } from '../admin/approvals/standing';
import { ApprovalStateError } from './approval-required';
import { resolveBrowserSession } from './browser-session';
import {
  ceremonyErrorPageOf,
  ceremonyErrorPageUrl,
} from './ceremony-error-page';
import { html, render } from './html';
import {
  type InteractionDecision,
  type InteractionState,
  startApprovalInteraction,
} from './interaction';
import { InteractionExpiredError } from './interaction-expired';
import type {
  ApprovalRequest,
  InteractionPersonalData,
  InteractionStep,
} from './interaction-record';
import { buildRealmUrl } from './realm-url';
import { type RealmRow, requestRealm } from './request-realm';
import { uiStylesheetLink } from './ui-assets';

/**
 * THE APPROVAL PAGE (#617; ADR-019 Decision 7, ADR-020 §3).
 *
 * A security operation runs only with a fresh approval bound to it (#512):
 * the admin API files one and answers with its `approvalUrl`,
 * `/approvals/{realmId}/{approvalId}` on the requester's realm. This module
 * turns that URL into the approver's decision, over the Interaction API, and
 * leaves every rule of who may decide what to the engine
 * (`admin/approvals/engine.ts`), which runs at the start and again at the
 * answer:
 *
 * 1. The start ({@link startApprovalPage}): the browser must hold a session
 *    of the realm. Its account is the approver, and the session's issue time
 *    stands in for a token's `iat`. When the engine finds that this account
 *    may decide this approval now (`startApproval`), the factor makes a
 *    challenge derived from the approval's `op_hash`, and an interaction of
 *    purpose `approval` starts in that browser at the `approval` step, ending
 *    no later than the approval expires. Every refusal gets one answer, the
 *    same for each ({@link sendApprovalRefused}): no session, a malformed id,
 *    an approval that is unknown, of another realm, not this account's to
 *    read or to approve, no longer pending or expired, or a server with no
 *    approval factor. Only whether the browser was signed in is told apart,
 *    which says nothing about the approval.
 * 2. The personal-data read ({@link approvalPersonalData}): the operation as
 *    its renderer showed it when the approval was filed, read from the stored
 *    approval, never kept in the interaction; the requester's note apart, as
 *    quoted text.
 * 3. The answer ({@link decideApproval}): only while the browser's active
 *    session is still the one that started it. `approve` hands the assertion
 *    to the factor through `completeApproval`, which verifies it once and
 *    records the approval with its audit row; a refused assertion shows the
 *    step again with `invalid_credentials` and a new challenge. `deny`
 *    declines the approval for good (`denyApproval`). Either ends the
 *    interaction; an approval the engine refuses by then ends it as refused.
 * 4. The end ({@link approvalEndUrl}): the realm's ceremony error page, when
 *    it names one (`approval_finished` or `approval_refused`), else the auth
 *    server's status page (`GET /approvals/status`).
 *
 * The factor is the deployment's (`fastify.approvalFactor`): the passkey
 * factor (#623) while passkeys are on (`WEBAUTHN_ENABLED`). A server with
 * passkeys off has none, and refuses every start.
 */

/** The step's URN. */
export const APPROVAL_STEP = stepUrn('approval');

/** How an approval's interaction ended, as its end page tells it. */
export const APPROVAL_RESULTS = [
  'approved',
  'denied',
  'cancelled',
  'refused',
] as const;

export type ApprovalResult = (typeof APPROVAL_RESULTS)[number];

/** Why a start or an answer was refused: logged, never answered. */
type Refusal =
  | 'no_session'
  | 'session_changed'
  | 'no_factor'
  | 'malformed'
  | 'not_found'
  | 'not_pending'
  | 'not_allowed'
  | 'display';

/** What {@link startApprovalPage} did. */
export type ApprovalPageStart =
  | { readonly kind: 'started'; readonly id: string }
  | { readonly kind: 'refused'; readonly signedIn: boolean };

/** The longest ceremony the step offers: the approval's own lifetime, five minutes. */
const MAX_CEREMONY_MS = 300_000;

/** The shortest the contract allows. */
const MIN_CEREMONY_MS = 1000;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Why the engine refused, or `undefined` for an error that is the server's. */
function refusalOf(error: unknown): Refusal | undefined {
  if (error instanceof NotFoundError) return 'not_found';
  if (error instanceof ApprovalStateError) return 'not_pending';
  if (error instanceof ForbiddenError) return 'not_allowed';
  if (error instanceof ApprovalRenderError) return 'display';
  return undefined;
}

/** Log a refusal: the operator's log says why; the answer does not. */
function logRefusal(
  request: FastifyRequest,
  refusal: Refusal,
  at: 'start' | 'answer'
): void {
  const fields = { approvalPageRefused: refusal, at };
  if (refusal === 'display') {
    request.log.error(
      fields,
      'an approval stored display data that cannot be shown'
    );
  } else if (refusal === 'no_factor') {
    request.log.warn(
      fields,
      'an approval was refused: this server has no approval factor (passkeys are off, WEBAUTHN_ENABLED)'
    );
  } else {
    request.log.info(fields, 'an approval page request was refused');
  }
}

/**
 * The `approval` step for `challenge`: the WebAuthn request options, with no
 * `allowCredentials`, under the realm's RP ID, for as long as the approval
 * lasts (at most five minutes).
 */
function approvalStep(
  realm: RealmRow,
  challenge: ApprovalChallenge,
  expiresAt: number,
  error?: 'invalid_credentials'
): InteractionStep {
  const left = Math.trunc(expiresAt - Date.now());
  return {
    name: APPROVAL_STEP,
    params: {
      challenge: challenge.challenge,
      rpId: resolveRpId(realm),
      timeout: Math.min(Math.max(left, MIN_CEREMONY_MS), MAX_CEREMONY_MS),
      userVerification: 'required',
    },
    alternatives: [],
    ...(error === undefined ? {} : { error }),
  };
}

/**
 * The browser's session as the approval page reads it: any session of the
 * realm, and whether it is still the one `held` was started with.
 */
async function sessionOf(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held?: ApprovalRequest
) {
  const session = await resolveBrowserSession(fastify, request, reply);
  const holds =
    session !== null &&
    held !== undefined &&
    session.sid === held.sid &&
    session.realmId === held.approverRealmId &&
    session.userId === held.approverId;
  return { session, holds };
}

/** The engine's decision for `held`, as the page hands it over. */
function decisionOf(
  request: FastifyRequest,
  held: ApprovalRequest
): ApprovalDecision {
  return {
    realmId: held.realmId,
    approvalId: held.approvalId,
    approver: { realmId: held.approverRealmId, accountId: held.approverId },
    sessionIssuedAtMs: held.sessionIssuedAtMs,
    ...(isTraceId(request.id) ? { traceId: request.id } : {}),
  };
}

/**
 * Start the approval page for the approval `ids` name (step 1 of the
 * module): an interaction at the `approval` step bound to this browser, or
 * one refusal, the same whatever the reason.
 */
export async function startApprovalPage(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  ids: { readonly realmId: unknown; readonly approvalId: unknown }
): Promise<ApprovalPageStart> {
  const { session } = await sessionOf(fastify, request, reply);
  const refused = (refusal: Refusal): ApprovalPageStart => {
    logRefusal(request, refusal, 'start');
    return { kind: 'refused', signedIn: session !== null };
  };
  if (session === null) return refused('no_session');
  const factor: ApprovalFactor | null = fastify.approvalFactor;
  if (factor === null) return refused('no_factor');
  const { realmId, approvalId } = ids;
  if (
    typeof realmId !== 'string' ||
    typeof approvalId !== 'string' ||
    !UUID.test(realmId) ||
    !UUID.test(approvalId)
  ) {
    return refused('malformed');
  }
  const held: ApprovalRequest = {
    realmId: realmId.toLowerCase(),
    approvalId: approvalId.toLowerCase(),
    approverRealmId: session.realmId,
    approverId: session.userId,
    sid: session.sid,
    sessionIssuedAtMs: session.createdAt,
  };
  let started: Awaited<ReturnType<typeof startApproval>>;
  try {
    started = await startApproval(fastify, factor, decisionOf(request, held));
  } catch (error) {
    const refusal = refusalOf(error);
    if (refusal === undefined) throw error;
    return refused(refusal);
  }
  const interaction = await startApprovalInteraction(request, reply, {
    request: held,
    step: approvalStep(
      requestRealm(request),
      started.challenge,
      started.expiresAt
    ),
    expiresAt: started.expiresAt,
  });
  return { kind: 'started', id: interaction.id };
}

/** `codePoint` escaped as the approval's display rules escape one: `\u{XXXX}`. */
function escaped(codePoint: string): string {
  const hex = (codePoint.codePointAt(0) ?? 0)
    .toString(16)
    .toUpperCase()
    .padStart(4, '0');
  return `\\u{${hex}}`;
}

/**
 * A display string of an approval as the Interaction API shows it: as the
 * approval stored it, which shows every character its display rules may not
 * show as it is escaped and a backslash doubled, with the characters the
 * contract's display rule also refuses escaped the same way: a markup
 * bracket, and a space at either end. Exported for its unit test.
 */
export function interactionDisplayText(stored: string): string {
  const shown = Array.from(stored, (codePoint) =>
    codePoint === '<' || codePoint === '>' ? escaped(codePoint) : codePoint
  );
  for (
    let index = 0;
    index < shown.length && shown[index] === ' ';
    index += 1
  ) {
    shown[index] = escaped(' ');
  }
  for (
    let index = shown.length - 1;
    index >= 0 && shown[index] === ' ';
    index -= 1
  ) {
    shown[index] = escaped(' ');
  }
  return shown.join('');
}

/**
 * The personal data of an approval's step (step 2 of the module): the
 * operation as the stored approval shows it, read now. Only while the
 * browser's active session is still the one that started the interaction,
 * its account may still read the approval, and the approval is still
 * pending.
 *
 * @throws {InteractionExpiredError} otherwise: nothing is left to decide here
 */
export async function approvalPersonalData(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held: ApprovalRequest
): Promise<InteractionPersonalData> {
  const { holds } = await sessionOf(fastify, request, reply, held);
  if (!holds) throw new InteractionExpiredError();
  // As an approver reads it, through migration 0093's function (the web role
  // holds no grant on the table), and only while the account may still read
  // it by the admin API's read rule (standing.ts): its authority on the realm,
  // or its part in the approval, can be gone since the interaction started.
  // Whether it may approve is judged at the answer.
  const approval = await approvalTheApproverMayRead(
    fastify,
    decisionOf(request, held)
  );
  if (
    approval === undefined ||
    shownStatus(approval, Date.now()) !== 'pending'
  ) {
    throw new InteractionExpiredError();
  }
  const display = storedDisplay(approval.display);
  // The renderer never returns an empty title; a stored one is not shown.
  if (display.title === '')
    throw new ApprovalRenderError('the stored display data has no title');
  const note = display.reason;
  return {
    operation: {
      id: display.operation,
      headline: interactionDisplayText(display.title),
      fields: display.fields.map((field) => ({
        label: interactionDisplayText(field.label),
        value: interactionDisplayText(field.value),
        ...(field.before === undefined
          ? {}
          : { before: interactionDisplayText(field.before) }),
      })),
    },
    ...(note === null || note.text === ''
      ? {}
      : {
          note: {
            type: 'quote',
            source: 'requester',
            text: interactionDisplayText(note.text),
          },
        }),
    ownRequest:
      approval.requesterKind === 'human' &&
      approval.requesterRealmId === held.approverRealmId &&
      approval.requesterId === held.approverId,
    approvalsRequired: approval.approvalsRequired,
    approvalsGiven: approval.approvals.length,
  };
}

/** A browser's JSON assertion, or `undefined` when it is not JSON. */
function parseResponse(text: string | undefined): unknown {
  if (text === undefined) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/** An answer to the `approval` step, as the step grammar read it. */
export interface ApprovalAnswer {
  readonly decision: 'approve' | 'deny';
  readonly webauthn_response?: string;
}

/**
 * Decide an answer to the `approval` step (step 3 of the module). `answered`
 * learns how the interaction ended, for the page the browser goes to.
 *
 * - The browser's active session is no longer the one that started it, or
 *   the server has no factor: refused, and nothing is decided.
 * - `deny`: the approval is declined for good (`denyApproval`).
 * - `approve`: the factor verifies the assertion once (`completeApproval`).
 *   One it refuses shows the step again with `invalid_credentials` and a new
 *   challenge; the engine wrote its `denied` audit row.
 * - An approval the engine refuses by now (gone, no longer pending, expired,
 *   or this account may no longer decide it): refused.
 */
export async function decideApproval(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  state: Extract<InteractionState, { readonly purpose: 'approval' }>,
  answer: ApprovalAnswer,
  answered: (result: Exclude<ApprovalResult, 'cancelled'>) => void
): Promise<InteractionDecision> {
  const held = state.request;
  const end = (
    result: Exclude<ApprovalResult, 'cancelled'>
  ): InteractionDecision => {
    answered(result);
    return { kind: 'finished' };
  };
  const refuse = (refusal: Refusal): InteractionDecision => {
    logRefusal(request, refusal, 'answer');
    return end('refused');
  };
  const { holds } = await sessionOf(fastify, request, reply, held);
  if (!holds) return refuse('session_changed');
  const decision = decisionOf(request, held);
  const factor: ApprovalFactor | null = fastify.approvalFactor;
  try {
    if (answer.decision === 'deny') {
      await denyApproval(fastify, decision);
      return end('denied');
    }
    if (factor === null) return refuse('no_factor');
    await completeApproval(fastify, factor, {
      ...decision,
      response: parseResponse(answer.webauthn_response),
    });
    return end('approved');
  } catch (error) {
    if (error instanceof ApprovalNotVerifiedError && factor !== null) {
      request.log.info(
        { approvalId: held.approvalId },
        'an approval assertion was refused: the step is shown again'
      );
      return askAgain(fastify, request, factor, decision, refuse);
    }
    const refusal = refusalOf(error);
    if (refusal === undefined) throw error;
    return refuse(refusal);
  }
}

/** The step again, with `invalid_credentials` and a new challenge, or refused. */
async function askAgain(
  fastify: FastifyInstance,
  request: FastifyRequest,
  factor: ApprovalFactor,
  decision: ApprovalDecision,
  refuse: (refusal: Refusal) => InteractionDecision
): Promise<InteractionDecision> {
  try {
    const again = await startApproval(fastify, factor, decision);
    return {
      kind: 'step',
      step: approvalStep(
        requestRealm(request),
        again.challenge,
        again.expiresAt,
        'invalid_credentials'
      ),
      personal: {},
    };
  } catch (error) {
    const refusal = refusalOf(error);
    if (refusal === undefined) throw error;
    return refuse(refusal);
  }
}

/**
 * Where the browser goes once an approval's interaction has ended (step 4
 * of the module): the realm's ceremony error page, when it names one, with
 * `approval_refused`, or `approval_finished` and how it ended; else the auth
 * server's status page.
 */
export function approvalEndUrl(
  fastify: FastifyInstance,
  request: FastifyRequest,
  result: ApprovalResult,
  signedIn = true
): string {
  const realm = requestRealm(request);
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  if (errorPage !== null) {
    return result === 'refused'
      ? ceremonyErrorPageUrl(request, errorPage, 'approval_refused', {
          signedIn,
        })
      : ceremonyErrorPageUrl(request, errorPage, 'approval_finished', {
          result,
        });
  }
  return buildRealmUrl(realm, `${APPROVAL_STATUS_PATH}?result=${result}`);
}

/** What the auth server's own page says, by how the approval ended. */
const PAGES: Readonly<
  Record<ApprovalResult | 'sign_in', { title: string; text: string }>
> = {
  approved: {
    title: 'Your approval is recorded',
    text: 'The admin who asked for this operation can run it once it holds every approval it needs.',
  },
  denied: {
    title: 'The request is declined',
    text: 'The operation will not run with this approval. The admin who asked for it can file a new request.',
  },
  cancelled: {
    title: 'Nothing was decided',
    text: 'The request stays open until it expires. Open its link again to approve or decline it.',
  },
  refused: {
    title: 'This approval link cannot be used',
    text: 'The request may be unknown, decided already, expired or not yours to approve, or this server may not take approvals yet. Ask the admin who sent you the link.',
  },
  sign_in: {
    title: 'Sign in to approve',
    text: 'Sign in to this site with your admin account, then open the approval link again.',
  },
};

/** Send the auth server's page for an approval that ended with `result`. */
function sendApprovalPage(
  reply: FastifyReply,
  page: keyof typeof PAGES,
  status: number
): FastifyReply {
  const { title, text } = PAGES[page];
  const body = render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">
            <h1>${title}</h1>
            <p>${text}</p>
          </main>
        </body>
      </html>`
  );
  reply.header('Content-Type', 'text/html; charset=utf-8');
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  return reply.code(status).send(body);
}

/**
 * Answer a refused start, the same for every reason but whether the browser
 * was signed in: `303` to the realm's ceremony error page with
 * `approval_refused` and `signed_in` when it names one, else the auth
 * server's page with `400`. Nothing is cached, and no `Referer` leaves it.
 */
export function sendApprovalRefused(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  signedIn: boolean
): FastifyReply {
  const errorPage = ceremonyErrorPageOf(fastify, requestRealm(request));
  if (errorPage !== null) {
    reply.header('Cache-Control', 'no-store');
    reply.header('Referrer-Policy', 'no-referrer');
    return reply.redirect(
      ceremonyErrorPageUrl(request, errorPage, 'approval_refused', {
        signedIn,
      }),
      303
    );
  }
  return sendApprovalPage(reply, signedIn ? 'refused' : 'sign_in', 400);
}

/**
 * The status page an approval ends on (`GET /approvals/status`): what its
 * `result` says, a value of {@link APPROVAL_RESULTS}; any other value, or
 * none, reads as `refused`, the page that claims nothing was decided. A realm
 * that names its ceremony error page gets `303` to it with the same ending;
 * a refused one says whether this browser holds a session of the realm, as
 * the contract's `signed_in` does.
 */
export async function answerApprovalStatus(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  result: unknown
): Promise<FastifyReply> {
  const ending: ApprovalResult =
    typeof result === 'string' &&
    (APPROVAL_RESULTS as readonly string[]).includes(result)
      ? (result as ApprovalResult)
      : 'refused';
  if (ceremonyErrorPageOf(fastify, requestRealm(request)) !== null) {
    const signedIn =
      ending !== 'refused' ||
      (await resolveBrowserSession(fastify, request, reply)) !== null;
    reply.header('Cache-Control', 'no-store');
    reply.header('Referrer-Policy', 'no-referrer');
    return reply.redirect(
      approvalEndUrl(fastify, request, ending, signedIn),
      303
    );
  }
  return sendApprovalPage(reply, ending, 200);
}
