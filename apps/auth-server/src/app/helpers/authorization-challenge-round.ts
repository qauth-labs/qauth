import {
  type CompletedSignIn,
  fipaChallenge,
  fipaOfferedSteps,
  fipaServedSteps,
  fipaStepNameOf,
  isFipaServedStep,
  readFipaAnswer,
  readInteractionTypesSupported,
  readSignInTransaction,
  REGISTRATION_NOT_ALLOWED,
  RESET_NOT_ALLOWED,
  type RoundAnswer,
  type RoundContext,
  roundEnvironmentOf,
  type RoundResult,
  signInAuditEvent,
  type SignInTransaction,
  signInTransactionSchema,
  StepAnswerError,
  type StepOffer,
  storedStepOf,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import type { FirstPartyFlow } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { env } from '../../config/env';
import { MINT_TRANSACTION } from '../constants';
import { accountPoliciesOf } from './account-policies';
import {
  attachAuthSessionUser,
  type AuthSessionState,
  bindAuthSession,
  completeAuthSession,
  countAuthSessionFailure,
  endAuthSession,
  markAuthSessionRound,
  mintAuthSessionHandle,
  startAuthSession,
} from './auth-session';
import {
  AUTHORIZATION_REQUEST_PARAMETERS,
  type ChallengeClient,
  type ChallengeGrant,
  type ChallengeRedirectReason,
  type ChallengeRequestRefusal,
  type ChallengeRequestRefusalReason,
  checkChallengeRequest,
  FROZEN_PARAMETER_MAX_LENGTH,
  type FrozenAuthorizationRequest,
  frozenRequestOf,
} from './authorization-challenge-request';
import { mintAuthorizationCode } from './authorization-code';
import { endBrowserSession } from './browser-session';
import { isAgentClient } from './client-kind';
import { unmetClientSignInPolicy } from './client-sign-in-session';
import { resolveIssuerIdentifier } from './discovery';
import type { Environment } from './environment-policy';
import {
  firstPartyFlowAllowed,
  firstPartyGateRefusal,
} from './first-party-gate';
import {
  createInteractionEngines,
  type InteractionEngines,
  type RequestCheckVerdict,
} from './interaction-engines';
import { interactionStepSchema } from './interaction-record';
import { ladderEndUserIp } from './password-attempts';
import { signInOvertaken } from './password-reset';
import { realmIssuer } from './realm-url';
import type { RealmRow } from './request-realm';
import { roundStartOf } from './sign-in-round-start';
import { emitUserEvent } from './user-events';

/**
 * THE ROUNDS OF THE AUTHORIZATION CHALLENGE ENDPOINT (#665; ADR-017
 * Decisions 3, 4 and 8): what a request that passed the route's edge, its
 * client authentication, its first-party gate and its end-user address is
 * answered, round 0 or a later one, by one round of the sign-in engine.
 *
 * Round 0 reads the authorization request and freezes it, with the client's
 * `interaction_types_supported`, in the transaction it starts; it may carry
 * an eager answer (`qauth_interaction_type` with the step's fields, the
 * eager password above all), so the happy path takes two calls. A later
 * round answers a step the last 403 offered, and the route has refused one
 * that carries an authorization-request parameter before taking its handle.
 *
 * The engine runs for the steps the client listed and this deployment serves
 * (and the identifier, which `login_hint` carries). Its rule 4, the
 * transport's request checks, is this endpoint's
 * (`authorization-challenge-request.ts`), given through the engines'
 * `request` hook, so its limiters (rule 3) answer a throttle with 429 before
 * any check can answer `redirect_to_web`.
 *
 * The answers (ADR-017 Decision 3's status table):
 *
 * - a completed sign-in, registration or reset: 200 with the code;
 * - the next step, or the same step with its `qauth_interaction_error`: 403
 *   `insufficient_authorization` with a new `auth_session`, its failures
 *   counted per step (three, five for an email code: past that, 400
 *   `invalid_session`);
 * - a step the client cannot render, `prompt=consent`, a scope the
 *   administrative consent does not cover, a registration or reset under
 *   `max_age` or `prompt=login`, no listing: 403 `redirect_to_web`;
 * - a throttle: 429 `temporarily_unavailable` with `Retry-After`, and a new
 *   `auth_session` when a later round's transaction may go on;
 * - a store the round needs is down: 503;
 * - the request checks' refusals, with their own codes; a registration or a
 *   reset the realm or the client no longer allows: 400 `unauthorized_client`.
 *
 * Every refusal of a round that took its handle ends the transaction: only
 * the answers that carry a new `auth_session` keep it. What the route refuses
 * before the take (client authentication, the gate, the end user's address,
 * a frozen or unsupported parameter, a DPoP proof that is missing, refused or
 * of another key) leaves it live.
 */

/** The step that selects the reset path (ADR-017 Decision 8). */
export const PASSWORD_RESET_STEP = stepUrn('password_reset');

/** The `step` label of a round that starts a transaction. */
export const INITIAL_STEP = 'initial';

/** The `step` label of a later round whose answered step is no FiPA step. */
export const CONTINUED_STEP = 'continued';

/**
 * The `Retry-After` of a round refused because a store failed (ADR-017
 * Decision 7, fail closed), as the sign-in engine's.
 */
export const STORE_RETRY_SECONDS = 5;

/** The flow a round 0 starts: registration, reset, or a sign-in. */
export function requestedFlow(
  body: Readonly<{ prompt?: string; qauth_interaction_type?: string }>
): FirstPartyFlow {
  const prompts = (body.prompt ?? '')
    .split(' ')
    .filter((value) => value.length > 0);
  if (prompts.includes('create')) return 'register';
  if (body.qauth_interaction_type === PASSWORD_RESET_STEP) return 'reset';
  return 'login';
}

const frozenRequestSchema = z.strictObject(
  Object.fromEntries(
    [...AUTHORIZATION_REQUEST_PARAMETERS, 'login_hint'].map((name) => [
      name,
      z.string().min(1).max(FROZEN_PARAMETER_MAX_LENGTH).optional(),
    ])
  )
);

/**
 * What a transaction keeps between rounds, in its `auth_session` state:
 * the engine's transaction, the step the last 403 was built from, the
 * client's listing and the authorization request, both frozen at round 0,
 * and the flow round 0 started.
 */
const challengeRoundStateSchema = z.strictObject({
  transaction: signInTransactionSchema,
  step: interactionStepSchema,
  listing: z.array(z.string().min(1).max(1024)).max(16),
  request: frozenRequestSchema,
  flow: z.enum(['register', 'reset']).optional(),
});

/** What a transaction keeps between rounds. */
interface ChallengeRoundState {
  readonly transaction: SignInTransaction;
  readonly step: z.infer<typeof interactionStepSchema>;
  readonly listing: readonly string[];
  readonly request: FrozenAuthorizationRequest;
  readonly flow?: 'register' | 'reset';
}

/** Read a taken state's round state; `null` when it holds none, or none that reads. */
export function readChallengeRoundState(
  state: AuthSessionState
): ChallengeRoundState | null {
  const parsed = challengeRoundStateSchema.safeParse(state.signIn);
  if (!parsed.success) return null;
  const transaction = readSignInTransaction(parsed.data.transaction);
  if (transaction === null) return null;
  return { ...parsed.data, transaction } as ChallengeRoundState;
}

/** A round the route passed on: its client authenticated and passed the gate. */
export interface ChallengeRoundInput {
  readonly realm: RealmRow;
  readonly client: ChallengeClient;
  readonly body: Readonly<Record<string, string | undefined>>;
  /** The end user's address the assertion named, canonical. */
  readonly endUserIp: string;
  /** The address the request came from, as an event carries it. */
  readonly peerIp: string;
  /** The client's effective environment in its realm (ADR-008 §5). */
  readonly environment: Environment;
  /** When the request arrived: the engine's timing floor runs from it. */
  readonly receivedAt: number;
  /** The `auth_session` state the route took for a later round; `null` at round 0. */
  readonly taken: AuthSessionState | null;
  /**
   * The thumbprint of the DPoP key this round proved (#716), or `null` with no
   * proof. The transaction round 0 starts and every code are bound to it; a
   * later round's is the one its transaction is bound to, which the route
   * checked when it took the handle.
   */
  readonly dpopJkt: string | null;
}

/** What the route answers for a round. */
export interface ChallengeRoundAnswer {
  readonly status: 200 | 400 | 403 | 429 | 503;
  readonly body: Readonly<Record<string, unknown>>;
  /** `Retry-After`, in seconds. */
  readonly retryAfter?: number;
  /** The metric's `step` label: `initial`, the answered FiPA step, or `continued`. */
  readonly step: string;
  /** The metric's `outcome` label: `code`, or the answer's `error`. */
  readonly outcome: string;
}

/** The rounds of the endpoint, over the engines they run. */
export interface ChallengeRounds {
  run(
    request: FastifyRequest,
    input: ChallengeRoundInput
  ): Promise<ChallengeRoundAnswer>;
}

export type { ChallengeClient } from './authorization-challenge-request';
import { noteRoundStart } from './sign-in-round-start';

/** Why a round refused its request, as `authorize_challenge.request_rejected` records it. */
type RoundRefusalReason =
  | ChallengeRequestRefusalReason
  | 'answer_not_offered'
  | 'interaction_type_missing'
  | 'invalid_answer'
  | 'session_store_unavailable'
  | 'sign_in_unavailable';

/** Why a round refused its session, as `authorize_challenge.session_rejected` records it. */
type SessionRefusalReason =
  | 'ended'
  | 'transaction_ended'
  | 'failures_exhausted'
  | 'subject_mismatch';

/** Why a round refused its client the flow, as `authorize_challenge.client_rejected` records it. */
type FlowRefusalReason =
  | 'flow_not_allowed'
  | 'registration_not_allowed'
  | 'reset_not_allowed';

/** A completed sign-in that signed somebody in: neither a registration nor a reset. */
type SignedIn = Extract<CompletedSignIn, { readonly authTime: number }>;

/** What the request checks found this round, read once the engine returns. */
type CheckedRound =
  | { readonly kind: 'refused'; readonly refusal: ChallengeRequestRefusal }
  | { readonly kind: 'redirect'; readonly reason: ChallengeRedirectReason }
  | { readonly kind: 'passed'; readonly grant: ChallengeGrant };

/** What finished a completed sign-in that signed nobody in: a registration or a reset. */
function finishedBy(signIn: CompletedSignIn): 'registration' | 'reset' | null {
  if (signIn.registered === true) return 'registration';
  if (signIn.recovered === true) return 'reset';
  return null;
}

/** The sign-in, when it signed somebody in. */
function signedInOf(signIn: CompletedSignIn): SignedIn | null {
  return signIn.registered === true || signIn.recovered === true
    ? null
    : (signIn as SignedIn);
}

/**
 * Build the rounds over the authorization challenge endpoint's engines
 * (`createInteractionEngines` with the `fipa` transport), built once, at
 * registration: building them registers an `onClose` hook.
 */
export function createChallengeRounds(
  fastify: FastifyInstance,
  options: { readonly engines?: InteractionEngines } = {}
): ChallengeRounds {
  const engines =
    options.engines ?? createInteractionEngines(fastify, { transport: 'fipa' });

  return {
    async run(request, input) {
      const {
        realm,
        client,
        body,
        endUserIp,
        peerIp,
        environment,
        receivedAt,
        taken,
        dpopJkt,
      } = input;
      const issuer = resolveIssuerIdentifier(realmIssuer(realm));
      const answered = body['qauth_interaction_type'];
      const stepLabel =
        taken === null
          ? INITIAL_STEP
          : ((answered === undefined ? undefined : fipaStepNameOf(answered)) ??
            CONTINUED_STEP);
      const addresses = { ipSource: 'asserted' as const, peerIp };
      const clientEvent = {
        realmId: realm.id,
        clientId: client.clientId,
        actor: 'client' as const,
        ip: endUserIp,
      };

      const answer = (
        status: ChallengeRoundAnswer['status'],
        error: string,
        extra: {
          readonly retryAfter?: number;
          readonly authSession?: string;
        } = {}
      ): ChallengeRoundAnswer => ({
        status,
        body: {
          error,
          ...(extra.authSession === undefined
            ? {}
            : { auth_session: extra.authSession }),
          iss: issuer,
        },
        ...(extra.retryAfter === undefined
          ? {}
          : { retryAfter: extra.retryAfter }),
        step: stepLabel,
        outcome: error,
      });

      /** End the transaction the round took, best effort: its handle is spent either way. */
      const endTransaction = async (): Promise<void> => {
        if (taken === null) return;
        try {
          await endAuthSession(
            fastify.redis,
            realm.id,
            taken.transactionId,
            taken.userId
          );
        } catch (err) {
          request.log.error(
            { err },
            'An auth_session transaction could not be ended'
          );
        }
      };

      /** Refuse the request, audited, and end its transaction. */
      const refuseRequest = async (
        status: 400 | 503,
        error: string,
        reason: RoundRefusalReason
      ): Promise<ChallengeRoundAnswer> => {
        await endTransaction();
        await emitUserEvent(
          request,
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
          { error, reason, ...addresses },
          clientEvent
        );
        return answer(
          status,
          error,
          status === 503 ? { retryAfter: STORE_RETRY_SECONDS } : {}
        );
      };

      /** Refuse the round's session with `invalid_session`, audited, and end its transaction. */
      const refuseSession = async (
        reason: SessionRefusalReason
      ): Promise<ChallengeRoundAnswer> => {
        await endTransaction();
        await emitUserEvent(
          request,
          'urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0',
          {
            reason,
            ...(taken === null ? {} : { transactionId: taken.transactionId }),
            ...addresses,
          },
          clientEvent
        );
        return answer(400, 'invalid_session');
      };

      /** Refuse the client the flow it runs, audited, and end its transaction. */
      const refuseClient = async (
        reason: FlowRefusalReason,
        flow: FirstPartyFlow
      ): Promise<ChallengeRoundAnswer> => {
        await endTransaction();
        await emitUserEvent(
          request,
          'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
          {
            error: 'unauthorized_client',
            reason,
            profile: 'native_backend',
            flow,
            ...addresses,
          },
          clientEvent
        );
        return answer(400, 'unauthorized_client');
      };

      /** Send the app on to a browser, audited, and end the transaction. */
      const redirect = async (
        reason:
          | ChallengeRedirectReason
          | 'step_not_offered'
          | 'step_not_available',
        flow: FirstPartyFlow
      ): Promise<ChallengeRoundAnswer> => {
        await endTransaction();
        await emitUserEvent(
          request,
          'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
          { flow, reason, ...addresses },
          clientEvent
        );
        return answer(403, 'redirect_to_web');
      };

      // What the round runs on: round 0's request, or the transaction's.
      let roundState: Omit<ChallengeRoundState, 'transaction' | 'step'> & {
        readonly transaction: SignInTransaction | null;
        /** The step the last 403 was built from; none before round 0 answers. */
        readonly step: ChallengeRoundState['step'] | null;
      };
      let roundAnswer: RoundAnswer | null = null;
      if (taken === null) {
        const listed = body['interaction_types_supported'];
        const listing =
          listed === undefined
            ? []
            : (readInteractionTypesSupported(listed) ?? []);
        const flow = requestedFlow(body);
        roundState = {
          transaction: null,
          step: null,
          listing,
          request: frozenRequestOf(body),
          ...(flow === 'login' ? {} : { flow }),
        };
        // The reset marker selects the path; any other step is an eager
        // answer (ADR-017 Decision 4). One to a step the client did not list
        // is ignored, unverified and uncounted, as the engine ignores one to
        // a step it would not ask next. With no listing, the request checks
        // send the app to a browser.
        if (
          answered !== undefined &&
          flow !== 'reset' &&
          isFipaServedStep(listing, answered)
        ) {
          roundAnswer = { step: answered, fields: body, encoding: 'form' };
        }
      } else {
        const stored = readChallengeRoundState(taken);
        if (stored === null) return refuseSession('ended');
        roundState = stored;
        // The flow the transaction runs, held to the client's `flows` as
        // they are now (ADR-017 Decision 2).
        const flow: FirstPartyFlow = stored.transaction.flow ?? 'login';
        if (firstPartyGateRefusal(client, flow) !== null) {
          return refuseClient('flow_not_allowed', flow);
        }
        // Only a step the last 403 named may be answered, and the request
        // names it when that 403 named several.
        const offered = fipaOfferedSteps(stored.step, stored.listing);
        const urn = answered ?? (offered.length === 1 ? offered[0] : undefined);
        if (urn === undefined) {
          return refuseRequest(
            400,
            'invalid_request',
            'interaction_type_missing'
          );
        }
        try {
          readFipaAnswer(stored.step, stored.listing, urn, body);
        } catch (err) {
          if (!(err instanceof StepAnswerError)) throw err;
          return refuseRequest(
            400,
            'invalid_request',
            err.code === 'not_offered' ? 'answer_not_offered' : 'invalid_answer'
          );
        }
        roundAnswer = { step: urn, fields: body, encoding: 'form' };
      }
      const { listing, request: frozen, flow } = roundState;
      const roundFlow = (
        transaction: SignInTransaction | null
      ): FirstPartyFlow => transaction?.flow ?? flow ?? 'login';

      // Rule 4, the request checks, run by the engine after its limiters.
      let checked: CheckedRound | undefined;
      engines.checkRequest(
        request,
        async (round): Promise<RequestCheckVerdict> => {
          const result = await checkChallengeRequest(
            fastify,
            realm,
            client,
            frozen
          );
          if (result.kind === 'refuse') {
            checked = { kind: 'refused', refusal: result };
            return { kind: 'refuse', code: result.error };
          }
          if (result.kind === 'redirect') {
            checked = { kind: 'redirect', reason: result.reason };
            return { kind: 'redirect' };
          }
          // A registration or a reset proves no authenticator, so it never
          // meets `max_age` or `prompt=login` (ADR-017 Decision 8).
          const switching =
            round.answered === 'register' ||
            round.answered === 'password_reset';
          if (
            result.freshSignIn &&
            (round.transaction.flow !== undefined || switching)
          ) {
            checked = { kind: 'redirect', reason: 'fresh_sign_in' };
            return { kind: 'redirect' };
          }
          // A client that lists no step continues in a browser, FiPA's own
          // continuation, so a generic FiPA client never dead-ends.
          if (!result.listed) {
            checked = { kind: 'redirect', reason: 'no_interaction_types' };
            return { kind: 'redirect' };
          }
          checked = { kind: 'passed', grant: result.grant };
          return { kind: 'continue' };
        }
      );

      // The request checks refuse a hint that is no address, before the
      // engine reads it (rule 6).
      const loginHint = frozen.login_hint;
      const freshSignIn =
        frozen.max_age !== undefined ||
        (frozen.prompt ?? '').split(' ').includes('login');
      const ladderIp = ladderEndUserIp({ ip: endUserIp });
      // The steps the engine may offer: those the client listed that this
      // deployment serves, and the identifier, which `login_hint` carries
      // (ADR-017 Decision 8: a registration lists no identifier step). One
      // the client did not list is answered `redirect_to_web`.
      const served = fipaServedSteps(listing);
      const context: RoundContext = {
        realm: { id: realm.id },
        client: { id: client.clientId },
        ...(loginHint === undefined ? {} : { loginHint }),
        serves: served.includes('identifier')
          ? served
          : [...served, 'identifier'],
        receivedAt,
        ...ladderIp,
        environment: roundEnvironmentOf(environment),
        sendCode: engines.sendCode(request, {
          ...(ladderIp.endUserIp === undefined
            ? {}
            : { endUserIp: ladderIp.endUserIp }),
          fipaClientId: client.clientId,
        }),
        audit: async (record) => {
          const event = signInAuditEvent(record);
          await emitUserEvent(request, event.type, event.data, {
            realmId: realm.id,
            clientId: client.clientId,
            userId: event.userId,
            actor: 'user',
            ip: endUserIp,
          });
        },
        ...(flow === undefined ? {} : { flow }),
        // `max_age` and `prompt=login` (ADR-017 Decision 3): no reset or
        // registration is offered.
        ...(freshSignIn ? { freshSignIn: true } : {}),
      };
      const engine = engines.of(
        accountPoliciesOf(fastify, realm).requireVerifiedAccount
      );
      try {
        await noteRoundStart(request);
      } catch (err) {
        request.log.error(
          { err },
          'The start of a sign-in round could not be read'
        );
        return refuseRequest(
          503,
          'temporarily_unavailable',
          'sign_in_unavailable'
        );
      }
      const result: RoundResult = await engines.forRequest(request, () =>
        engine.advance(roundState.transaction, roundAnswer, context)
      );

      switch (result.kind) {
        case 'complete': {
          if (checked?.kind !== 'passed') {
            throw new Error('a sign-in completed without its request checks');
          }
          // A registration on an address that has an account signs it in:
          // a sign-in code only for a client whose `flows` list `login`
          // (ADR-017 Decision 2).
          if (
            signedInOf(result.signIn) !== null &&
            !firstPartyFlowAllowed(client, 'login')
          ) {
            return refuseClient('flow_not_allowed', 'login');
          }
          // A registration or a reset proves no authenticator, so the engine
          // completes it whatever the MFA policy says. A client that asks for
          // MFA of its own (#1511) gets no code on one, as on the hosted
          // pages: the person signs in there, and sets a second factor up.
          if (
            signedInOf(result.signIn) === null &&
            (await unmetClientSignInPolicy(fastify, client, {
              realmId: realm.id,
              userId: result.signIn.subject,
            })) !== null
          ) {
            return redirect(
              'step_not_available',
              roundFlow(roundState.transaction)
            );
          }
          if (taken !== null) {
            let completed: boolean;
            try {
              completed = await completeAuthSession(fastify.redis, taken);
            } catch (err) {
              request.log.error({ err }, 'The auth_session store failed');
              return refuseRequest(
                503,
                'temporarily_unavailable',
                'session_store_unavailable'
              );
            }
            // A replay or a reset ended it while the round ran: no code.
            if (!completed) return refuseSession('ended');
          }
          const minted = await mintChallengeCode(fastify, request, {
            realm,
            client,
            endUserIp,
            grant: checked.grant,
            signIn: result.signIn,
            dpopJkt,
          });
          // The password changed, or a credential went, while this round was
          // checked: the session just written ends, and its code with it. A
          // registration or a reset proved no older password.
          const signedIn = signedInOf(result.signIn);
          if (
            signedIn !== null &&
            (await signInOvertaken(fastify, realm.id, signedIn.subject, {
              receivedAt,
              began: roundStartOf(request),
              ownChange: signedIn.ownPasswordChange,
            }))
          ) {
            if (minted.sid !== null) {
              await endBrowserSession(
                fastify,
                realm.id,
                minted.sid,
                'reset',
                { type: 'system' },
                result.signIn.subject
              );
            }
            return refuseSession('ended');
          }
          return {
            status: 200,
            body: { authorization_code: minted.code, iss: issuer },
            step: stepLabel,
            outcome: 'code',
          };
        }

        case 'step':
          return offerStep(result.offer, result.transaction);

        // The endpoint starts no upstream provider; the engine offers none
        // without a starter. Defensive: a browser can.
        case 'upstream':
          return redirect('step_not_available', roundFlow(result.transaction));

        // The request checks' redirect, or the engine's own for a reset
        // under a fresh sign-in (rule 4); else a step the sign-in needs that
        // this endpoint cannot serve.
        case 'redirect':
          return redirect(
            result.reason !== 'request'
              ? 'step_not_available'
              : checked?.kind === 'redirect'
                ? checked.reason
                : 'fresh_sign_in',
            roundFlow(roundState.transaction)
          );

        case 'refused':
          switch (result.reason) {
            case 'transaction_ended':
              // An answer that named another account (ADR-017 Decision 4).
              return refuseSession(
                result.cause === 'subject_mismatch'
                  ? 'subject_mismatch'
                  : 'transaction_ended'
              );
            case 'throttled':
              return throttle(result.retryAfterSeconds, result.transaction);
            case 'unavailable':
              return refuseRequest(
                503,
                'temporarily_unavailable',
                'sign_in_unavailable'
              );
            case 'invalid_answer':
              return refuseRequest(400, 'invalid_request', 'invalid_answer');
            case 'request_refused':
              if (result.code === REGISTRATION_NOT_ALLOWED) {
                return refuseClient('registration_not_allowed', 'register');
              }
              if (result.code === RESET_NOT_ALLOWED)
                return refuseClient('reset_not_allowed', 'reset');
              if (checked?.kind !== 'refused') {
                throw new Error(
                  `a round refused with ${result.code} the checks did not give`
                );
              }
              return refuseRequest(
                400,
                checked.refusal.error,
                checked.refusal.reason
              );
          }
      }

      /** Bind the next round's handle, round 0's or a later one's. */
      async function bindNext(
        signIn: Readonly<Record<string, unknown>>,
        subject: string | undefined,
        handle: string,
        failedStep: string | undefined
      ): Promise<ChallengeRoundAnswer | null> {
        try {
          if (taken === null) {
            const started = await startAuthSession(fastify.redis, {
              realmId: realm.id,
              clientId: client.clientId,
              endUserIp,
              ttlSeconds: env.FIRST_PARTY_AUTH_SESSION_TTL,
              handle,
              signIn,
              ...(dpopJkt === null ? {} : { dpopJkt }),
              ...(subject === undefined ? {} : { userId: subject }),
              ...(failedStep === undefined
                ? {}
                : { failures: { [failedStep]: 1 } }),
            });
            markAuthSessionRound(request, started.state.transactionId);
            return null;
          }
          let next: AuthSessionState | null = { ...taken, signIn };
          if (failedStep !== undefined) {
            const counted = countAuthSessionFailure(next, failedStep);
            if (counted.exhausted) return refuseSession('failures_exhausted');
            next = counted.state;
          }
          if (subject !== undefined) {
            next = await attachAuthSessionUser(fastify.redis, next, subject);
            if (next === null) return refuseSession('subject_mismatch');
          }
          const bound = await bindAuthSession(
            fastify.redis,
            next,
            Date.now(),
            handle
          );
          // The transaction ended or expired while the round ran.
          return bound === null ? refuseSession('ended') : null;
        } catch (err) {
          request.log.error({ err }, 'The auth_session store failed');
          return refuseRequest(
            503,
            'temporarily_unavailable',
            'session_store_unavailable'
          );
        }
      }

      /** Answer the engine's next step: 403 `insufficient_authorization`, or a browser. */
      async function offerStep(
        offer: StepOffer,
        transaction: SignInTransaction
      ): Promise<ChallengeRoundAnswer> {
        const handle = mintAuthSessionHandle();
        const response = fipaChallenge(offer, {
          issuer,
          newAuthSession: () => handle,
          interactionTypesSupported: [...listing],
        });
        if (response.body.error === 'redirect_to_web') {
          return redirect('step_not_offered', roundFlow(transaction));
        }
        const stored = storedStepOf(offer);
        const refused =
          offer.current.error === undefined ? undefined : stored.name;
        const signIn = {
          transaction,
          step: stored,
          listing: [...listing],
          request: frozen,
          ...(flow === undefined ? {} : { flow }),
        };
        const failed = await bindNext(
          signIn,
          transaction.subject,
          handle,
          refused
        );
        if (failed !== null) return failed;
        return {
          status: 403,
          body: { ...response.body },
          step: stepLabel,
          outcome: 'insufficient_authorization',
        };
      }

      /** Answer a throttle: 429, with a handle when a later round's transaction may go on. */
      async function throttle(
        retryAfter: number,
        transaction: SignInTransaction
      ): Promise<ChallengeRoundAnswer> {
        // Round 0 started nothing to go on with.
        if (taken === null || roundState.step === null) {
          return answer(429, 'temporarily_unavailable', { retryAfter });
        }
        const handle = mintAuthSessionHandle();
        const signIn = {
          transaction,
          step: roundState.step,
          listing: [...listing],
          request: frozen,
          ...(flow === undefined ? {} : { flow }),
        };
        const failed = await bindNext(
          signIn,
          transaction.subject,
          handle,
          undefined
        );
        if (failed !== null) return failed;
        return answer(429, 'temporarily_unavailable', {
          retryAfter,
          authSession: handle,
        });
      }
    },
  };
}

/** What the code is minted for. */
interface ChallengeMint {
  readonly realm: RealmRow;
  readonly client: ChallengeClient;
  readonly endUserIp: string;
  readonly grant: ChallengeGrant;
  readonly signIn: CompletedSignIn;
  /** The DPoP key the token request must prove (FiPA §9.5.1), or `null`. */
  readonly dpopJkt: string | null;
}

/**
 * Mint the round's authorization code (ADR-017 Decision 10, #664) under the
 * administrative consent (Decision 9), and record it, in one transaction:
 * `consent.administrative`, with this endpoint's path, and
 * `authorization.completed`. No browser holds a session here, so every code
 * names a logout-only session the mint writes, which lasts the realm's
 * browser session lifetime: its `sid` is what back-channel logout and
 * RP-initiated logout name, and a refresh family the code starts lives no
 * longer than it (#958). A sign-in's code carries its `amr` and `auth_time`,
 * and its session (`app_sign_in`, #665) records them too. A registration or
 * a reset carries neither, and leaves a session of its own kind (#1144).
 */
async function mintChallengeCode(
  fastify: FastifyInstance,
  request: FastifyRequest,
  mint: ChallengeMint
): Promise<{ readonly code: string; readonly sid: string | null }> {
  const { realm, client, endUserIp, grant, signIn, dpopJkt } = mint;
  const finished = finishedBy(signIn);
  const signedIn = signedInOf(signIn);
  const expiresAt =
    Date.now() + (realm.ssoMaxLifespan ?? env.SESSION_COOKIE_TTL) * 1000;
  const sessionFields = {
    realmId: realm.id,
    expiresAt,
    // The end user's address, as the backend asserted it; the request's
    // `User-Agent` is the backend's.
    ipAddress: endUserIp,
    userAgent: null,
  };
  const userEvent = {
    realmId: realm.id,
    userId: signIn.subject,
    clientId: client.clientId,
    actor: 'user' as const,
    ip: endUserIp,
  };
  return fastify.db.transaction(async (tx) => {
    const minted = await mintAuthorizationCode(
      fastify,
      {
        issuedVia: 'authorization_challenge',
        realmId: realm.id,
        challengeRedirectUri: grant.redirectUri,
        codeChallenge: grant.codeChallenge,
        codeChallengeMethod: grant.codeChallengeMethod,
        oauthClientId: client.id,
        userId: signIn.subject,
        scopes: [...grant.scopes],
        resource: [...grant.resources],
        nonce: grant.nonce,
        state: grant.state,
        authTime: signedIn?.authTime ?? null,
        amr:
          signedIn !== null && signedIn.amr.length > 0
            ? [...signedIn.amr]
            : null,
        upstream: signedIn?.upstream ?? null,
        ...(signedIn?.upstream === undefined
          ? {}
          : { silentSignIn: signedIn.silent === true }),
        // No new `acr` (ADR-017 Decision 10).
        assuranceLevel: null,
        sessionExpiresAt: expiresAt,
        // FiPA §9.5.1 (#716): the token request must prove the same key.
        dpopJkt,
        // The administrative consent stands for later requests, as the
        // consent skip does (#916); an agent client never passes the gate.
        remembered: true,
        agentClient: isAgentClient(client),
        // The endpoint takes no `authorization_details`.
        agentTask: null,
        consentBasis: 'administrative',
        // #1687: no consent step showed any.
        spawnAudience: null,
        // #1696: nor one that named an agent.
        agentId: null,
        session:
          finished !== null
            ? { ...sessionFields, logoutOnly: finished }
            : {
                ...sessionFields,
                logoutOnly: 'app_sign_in',
                recoveryCodeUsed: signedIn?.recoveryCode === true,
                newCredentialIds: [...(signedIn?.newCredentials ?? [])],
              },
      },
      tx
    );
    // The session was written in this transaction, so nothing can have
    // ended it.
    if (minted === 'session_ended')
      throw new Error('a challenge code lost the session it wrote');
    await emitUserEvent(
      request,
      'urn:qauth:event:consent.administrative:v1-rc.0',
      {
        basis: grant.administrativeConsent.basis,
        scopes: [...grant.administrativeConsent.scopes],
        ...(grant.resources.length > 0
          ? { resources: [...grant.resources] }
          : {}),
        path: '/oauth/authorize-challenge',
      },
      { ...userEvent, tx }
    );
    await emitUserEvent(
      request,
      'urn:qauth:event:authorization.completed:v1-rc.0',
      {},
      { ...userEvent, tx }
    );
    return minted;
  }, MINT_TRANSACTION);
}
