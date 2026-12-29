import type {
  RoundResult,
  WalletProof,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { WalletStatus } from '@qauth-labs/shared-interaction-contract';
import { normalizeEmail } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { asksForWalletLink } from './authorization-actions';
import { resolveBrowserSession } from './browser-session';
import type { EngineMailer } from './engine-mail';
import { isFreshSignIn } from './fresh-sign-in';
import {
  answerInteraction,
  type InteractionDecision,
  type InteractionState,
  readBoundInteraction,
  readInteractionStep,
} from './interaction';
import { decisionOf } from './interaction-engines';
import { AlreadyShownError } from './interaction-errors';
import { InteractionExpiredError } from './interaction-expired';
import {
  eventClientIdOf,
  type InteractionStep,
  type InteractionTransaction,
} from './interaction-record';
import type { QrCode } from './qr-code';
import { requestRealm } from './request-realm';
import { signInClientOf } from './sign-in-policy';
import type { SignInMethod } from './sign-in-record';
import { sessionProvesStrongestFactor } from './strongest-factor';
import { startWalletFlow, type WalletFlowStart } from './wallet-flow-start';
import {
  advanceWalletLinkFlow,
  type WalletLinkConfirmation,
  type WalletLinkFlowOutcome,
} from './wallet-link-flow';
import {
  decideSignalGate,
  discardWalletPresentation,
  readWalletLoginFlow,
  readWalletPresentationSignalRecord,
  terminateWalletFlow,
  type WalletFlowSurface,
  type WalletLoginFlow,
} from './wallet-login-flow';
import { resolveWalletLoginCapabilityIn } from './wallet-login-request';
import type { PresentedWalletLink } from './wallet-presentation';
import {
  advanceWalletSignInFlow,
  type WalletSignInOutcome,
} from './wallet-sign-in-flow';
import {
  shownWalletFlow,
  SIGN_IN_STEP,
  WALLET_LINK_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
  WALLET_STEP,
  WALLET_STEPS,
  walletLinkStep,
  walletPresentationStep,
  type WalletPurpose,
  walletQrCode,
  type WalletResult,
  walletResultStep,
  walletStep,
} from './wallet-steps';

/**
 * A SIGN-IN WITH A WALLET, AND THE LINK OF ONE, AS STEPS OF AN INTERACTION
 * (#620; ADR-019 Decisions 5 and 6, ADR-013): what an answer to a wallet step
 * does, what the page may ask while the wallet works, and how the wallet's
 * return leg moves the interaction on.
 *
 * The presentation itself stays where ADR-013 put it: the flow record, bound
 * to the browser by `__Host-qauth_wallet_flow`, and two state machines
 * (`wallet-sign-in-flow.ts`, `wallet-link-flow.ts`) that alone say what a
 * presentation proved. This module only turns their word into the
 * interaction's next step:
 *
 * - A wallet on ANOTHER device: the answer to `wallet_presentation` completes
 *   the presentation once the wallet has responded, and with it the sign-in,
 *   unless the sign-in engine asks for more: the realm's second factor, or
 *   what an admin required of the account. That step is then the
 *   interaction's next one.
 * - A wallet on THIS device: only the return leg completes it (OID4VP 1.0
 *   §14.2). It signs the browser in, in the tab the wallet opened, and leaves
 *   the interaction at `wallet_result`, which the tab that started it answers
 *   to go on: that tab is the one that holds the client's `state` and PKCE
 *   verifier. Where the engine asks for more, nobody is signed in yet, and the
 *   tab that started it shows the engine's step. For a link it first asks:
 *   the person confirms the presented credential on the page the return leg
 *   shows, and that post links it.
 *
 * Nothing here takes a URL from the browser: the interaction holds the request
 * the sign-in is for, so no address says where to go back to.
 */

/** The interactions a wallet step can be part of. */
type WalletState = Extract<
  InteractionState,
  { readonly purpose: 'authorization' | 'account' }
>;

/** Whether `state` is one a wallet step can be part of. */
function takesWallet(state: InteractionState): state is WalletState {
  return state.purpose === 'authorization' || state.purpose === 'account';
}

/**
 * `state`, when an answer of `type` is this module's to decide: an answer to a
 * wallet step or beside one, or the wallet offered beside a sign-in's first
 * step. `undefined` for every other answer.
 */
export function walletStateFor(
  state: InteractionState,
  type: unknown
): WalletState | undefined {
  return takesWallet(state) &&
    (WALLET_STEPS.includes(state.step.name) || type === WALLET_STEP)
    ? state
    : undefined;
}

/**
 * What the wallet's credential is for in `state`: an account interaction of
 * intent `wallet` links it, and so does the interaction an authorization
 * request with `qauth_action=link_wallet` goes on to (#1507).
 */
function purposeOf(state: WalletState): WalletPurpose {
  const link =
    state.purpose === 'account'
      ? state.request.intent === 'wallet'
      : asksForWalletLink(state.request);
  return link ? 'link' : 'sign_in';
}

/** What a wallet answer tells the route beyond the next step. */
export interface WalletAnswered {
  /** The answer signed the person in, by this method: the finish records it. */
  readonly signedIn: (how: SignInMethod) => void;
  /**
   * The interaction finishes with nothing left to record: the return leg
   * recorded the sign-in, or the interaction was for a link that is over
   * (`link`).
   */
  readonly concluded: (what: WalletPurpose) => void;
}

/** Runs the sign-in engine's round for a wallet's proof. */
export type WalletCompletion = (proof: WalletProof) => Promise<RoundResult>;

/**
 * The interaction's next state for the engine's round after a wallet's proof.
 * An engine that ended the transaction refuses as every other refused
 * presentation is; one that asks for a step no page here can show has nothing
 * more for a wallet, and the person signs in another way.
 */
function completedDecision(
  reply: FastifyReply,
  round: RoundResult,
  receivedAt: number,
  identifier: string
): InteractionDecision {
  if (round.kind === 'redirect')
    return atStep(walletResultStep('sign_in', 'unavailable'));
  if (round.kind === 'refused' && round.reason === 'transaction_ended') {
    return atStep(walletResultStep('sign_in', 'rejected'));
  }
  const decision = decisionOf(reply, round, receivedAt);
  // An account with no address of its own is shown by the asserted one.
  return decision.kind === 'authenticated' &&
    decision.signIn.identifier === undefined
    ? { ...decision, signIn: { ...decision.signIn, identifier } }
    : decision;
}

/** What {@link decideWalletAnswer} is given. */
export interface WalletAnswer {
  readonly interactionId: string;
  readonly state: WalletState;
  /** The step the answer names: the current one, or an alternative of it. */
  readonly type: unknown;
  /** The answer's members, read by the step grammar. */
  readonly given: Readonly<Record<string, unknown>>;
  /** The sign-in's first step again, as the engine offers it. */
  readonly restart: () => Promise<InteractionDecision>;
  /**
   * The sign-in engine's round for what a wallet's credential proved
   * (`SignInEngine.completeWallet`), as this answer's rounds run.
   */
  readonly complete: WalletCompletion;
  readonly answered: WalletAnswered;
  /** Tells the account's owner by email of a wallet that was linked (#1507). */
  readonly mailer: EngineMailer;
}

/**
 * Decide an answer to a wallet step. Runs once the interaction's turn is
 * taken, as every decision does.
 *
 * Leaving a presentation ends it: whatever the wallet still sends then finds
 * no flow, and its return leg is refused.
 */
export async function decideWalletAnswer(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  answer: WalletAnswer
): Promise<InteractionDecision> {
  const { state, type, given } = answer;
  if (type !== WALLET_PRESENTATION_STEP)
    await leavePresentation(fastify, state);
  switch (type) {
    case SIGN_IN_STEP:
      return answer.restart();
    case WALLET_STEP:
      // With neither member the answer is the path marker to the step (#620).
      return given['device'] === undefined
        ? atStep(walletStep())
        : startPresentation(
            fastify,
            request,
            reply,
            'sign_in',
            signInClientOf(state),
            {
              mode: 'login',
              interactionId: answer.interactionId,
              // ADR-009 §1 stores it in `user_credentials.external_sub`, the
              // column the password provider fills with a normalized email, so
              // it is normalized the same way.
              assertedIdentifier: normalizeEmail(String(given['login_hint'])),
              sameDevice: given['device'] === 'this',
            }
          );
    case WALLET_LINK_STEP: {
      if (given['device'] === undefined) return atStep(walletLinkStep());
      const linkUserId = await linkingUser(fastify, request, reply, state);
      // A wallet is a new way into the account, so its link rests on a recent
      // sign-in (ADR-017 Decision 8), not on a page left open since.
      if (!isFreshSignIn(state.transaction.authTime, Date.now())) {
        return atStep(walletResultStep('link', 'expired'));
      }
      // A link is no sign-in to the client: the realm alone allows it (#1511).
      return startPresentation(fastify, request, reply, 'link', undefined, {
        mode: 'link',
        interactionId: answer.interactionId,
        linkUserId,
      });
    }
    case WALLET_PRESENTATION_STEP:
      return checkPresentation(fastify, request, reply, answer);
    case WALLET_RESULT_STEP:
      return afterResult(answer);
    default:
      // The step grammar let the answer through, so it names a step above.
      throw new Error(
        'an answer beside a wallet step that no wallet step offers'
      );
  }
}

/** The next state at `step`, a sign-in's from nothing: whatever the engine had begun ends. */
function atStep(step: InteractionStep): InteractionDecision {
  return { kind: 'step', step, signInTransaction: null };
}

/** End the presentation `state` shows, when the person leaves it for another step. */
async function leavePresentation(
  fastify: FastifyInstance,
  state: WalletState
): Promise<void> {
  if (state.walletFlow === undefined) return;
  const { handle } = state.walletFlow;
  const flow = await readWalletLoginFlow(fastify, handle);
  if (flow !== null) await terminateWalletFlow(fastify, handle, flow);
}

/**
 * Start a presentation and show it. A realm that can no longer take a
 * wallet's credential, and a request that cannot be built, are one outcome to
 * the person, `unavailable`; the reason is the operator's, and logged. A
 * signer that is briefly away (`503`) is not: the answer is refused as any
 * other step's is, and can be sent again.
 */
async function startPresentation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  purpose: WalletPurpose,
  clientId: string | undefined,
  start: WalletFlowStart
): Promise<InteractionDecision> {
  const capability = await resolveWalletLoginCapabilityIn(
    fastify,
    requestRealm(request),
    clientId
  );
  if (capability === undefined)
    return atStep(walletResultStep(purpose, 'unavailable'));
  try {
    const started = await startWalletFlow(
      fastify,
      request,
      reply,
      capability,
      start
    );
    return {
      kind: 'step',
      step: walletPresentationStep(purpose, started),
      signInTransaction: null,
      walletFlow: { handle: started.handle },
    };
  } catch (error) {
    if (error instanceof TemporarilyUnavailableError) throw error;
    request.log.error({ err: error }, 'failed to start a wallet presentation');
    return atStep(walletResultStep(purpose, 'unavailable'));
  }
}

/**
 * The user a link is for: the one the interaction was started for, whose
 * browser session is still live in this browser, active, and proved the
 * account's strongest factor. `undefined` for anything else: a link never
 * attaches a credential to an account the browser has left, nor on the word of
 * a weaker way in.
 */
async function linkingUserOf(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  state: WalletState
): Promise<string | undefined> {
  const { userId } = state.transaction;
  const session = await resolveBrowserSession(fastify, request, reply);
  if (
    purposeOf(state) !== 'link' ||
    session === null ||
    session.userId !== userId
  ) {
    return undefined;
  }
  const { id: realmId } = requestRealm(request);
  return (await sessionProvesStrongestFactor(fastify, realmId, session))
    ? userId
    : undefined;
}

/**
 * {@link linkingUserOf}, for a link that starts: without that user the answer
 * ends as one to an expired interaction does.
 *
 * @throws {InteractionExpiredError}
 */
async function linkingUser(
  ...link: Parameters<typeof linkingUserOf>
): Promise<string> {
  const userId = await linkingUserOf(...link);
  if (userId === undefined) throw new InteractionExpiredError();
  return userId;
}

/** The answer to `wallet_presentation`: advance the presentation as far as it can go. */
async function checkPresentation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  answer: WalletAnswer
): Promise<InteractionDecision> {
  const { state } = answer;
  // Before the account is read (#748): the issue time of the session.
  const receivedAt = Date.now();
  const again: InteractionDecision = {
    kind: 'step',
    step: state.step,
    ...(state.walletFlow === undefined ? {} : { walletFlow: state.walletFlow }),
  };
  const moved = await advancePresentation(
    fastify,
    request,
    reply,
    answer,
    'poll'
  );
  // A poll never gets as far as the question: only the return leg asks it.
  if (moved.kind === 'pending' || moved.kind === 'confirm') return again;
  if (moved.kind === 'ended')
    return atStep(walletResultStep(purposeOf(state), moved.outcome));
  // A wallet on another device proved the account: the answer that found it
  // completes the sign-in, and the interaction with it, once the engine owes
  // nothing more.
  const { proof, identifier } = moved;
  const decision = completedDecision(
    reply,
    await answer.complete(proof),
    receivedAt,
    identifier
  );
  if (decision.kind === 'authenticated') {
    answer.answered.signedIn({
      method: 'wallet',
      verifierProfile: proof.verifierProfile,
    });
  }
  return decision;
}

/** What advancing a presentation came to. */
type Advanced =
  | { readonly kind: 'pending' }
  | {
      readonly kind: 'ended';
      readonly outcome: Exclude<WalletResult, 'signed_in'>;
    }
  | {
      readonly kind: 'confirm';
      readonly token: string;
      readonly presented: PresentedWalletLink;
    }
  | ({ readonly kind: 'authenticated' } & Omit<
      Extract<WalletSignInOutcome, { status: 'authenticated' }>,
      'status'
    >);

/**
 * Advance the presentation the current step shows, through the state machine
 * of what it is for.
 */
async function advancePresentation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held: Pick<WalletAnswer, 'interactionId' | 'state' | 'mailer'>,
  via: WalletFlowSurface,
  confirmation?: WalletLinkConfirmation
): Promise<Advanced> {
  const { state, interactionId } = held;
  // A presentation step with no presentation is a record no server writes.
  if (state.walletFlow === undefined)
    return { kind: 'ended', outcome: 'expired' };
  const { handle } = state.walletFlow;
  if (purposeOf(state) === 'link') {
    const userId = await linkingUserOf(fastify, request, reply, state);
    if (userId === undefined) {
      // The return leg is a foreign landing. The tab that waits is told that
      // the request is over: refused, it would find the same step and the same
      // status, and ask again until the interaction ends.
      if (via === 'return') throw new InteractionExpiredError();
      await leavePresentation(fastify, state);
      return { kind: 'ended', outcome: 'expired' };
    }
    return linkOutcome(
      await advanceWalletLinkFlow(fastify, request, handle, userId, {
        via,
        mailer: held.mailer,
        ...(confirmation === undefined ? {} : { confirmation }),
      })
    );
  }
  const clientId = signInClientOf(state);
  const outcome = await advanceWalletSignInFlow(
    fastify,
    request,
    { handle, interactionId, clientId },
    via
  );
  if (outcome.status === 'pending') return { kind: 'pending' };
  if (outcome.status !== 'authenticated')
    return { kind: 'ended', outcome: outcome.status };
  const { proof, identifier } = outcome;
  return { kind: 'authenticated', proof, identifier };
}

/** The link machine's word as the step says it. */
function linkOutcome(outcome: WalletLinkFlowOutcome): Advanced {
  if (outcome.status === 'pending') return { kind: 'pending' };
  if (outcome.status === 'confirm') {
    return {
      kind: 'confirm',
      token: outcome.token,
      presented: outcome.presented,
    };
  }
  if (outcome.status === 'linked') {
    return { kind: 'ended', outcome: outcome.rebound ? 'rebound' : 'linked' };
  }
  return { kind: 'ended', outcome: outcome.status };
}

/**
 * The answer to `wallet_result`: go on after a completed presentation, start
 * again after one that failed, and go back where a new try would change
 * nothing.
 */
async function afterResult(answer: WalletAnswer): Promise<InteractionDecision> {
  const { state, answered } = answer;
  const outcome = state.step.params['outcome'] as WalletResult;
  if (outcome === 'rejected' || outcome === 'expired') {
    return atStep(
      purposeOf(state) === 'link' ? walletLinkStep() : walletStep()
    );
  }
  if (purposeOf(state) === 'sign_in' && outcome !== 'signed_in')
    return answer.restart();
  // Signed in on the return leg, which recorded it, or a link that is over.
  answered.concluded(purposeOf(state));
  return { kind: 'finished' };
}

/**
 * Whether the page should answer `wallet_presentation` now
 * (`interactions.walletStatus.get`): `pending` while the wallet may still
 * respond or bring the browser back, `ready` once an answer would move the
 * interaction on, `moved` once it stands at another step. It reads, and
 * completes nothing: a request that changes something is the answer, with its
 * CSRF value.
 *
 * @throws {InteractionExpiredError} when the id names no live interaction or
 *   the flow cookie does not bind it
 */
export async function readWalletStatus(
  request: FastifyRequest,
  id: unknown
): Promise<WalletStatus> {
  const fastify = request.server;
  const held = await readBoundInteraction(request, id);
  if (held.step.name !== WALLET_PRESENTATION_STEP) return 'moved';
  const flow = await shownWalletFlow(fastify, held);
  if (flow === null) return 'ready';
  const signal = await readWalletPresentationSignalRecord(
    fastify,
    flow.stateHash
  );
  if (
    signal === null ||
    decideSignalGate(signal, flow, 'poll').verdict === 'pending'
  ) {
    return 'pending';
  }
  return 'ready';
}

/**
 * The QR code of the current `wallet_presentation` step, for a wallet on
 * another device; `undefined` at any other step, which holds another code.
 *
 * @throws {InteractionExpiredError} as {@link readWalletStatus}
 * @throws {AlreadyShownError} once the presentation ended, or for one that is
 *   shown as a link
 */
export async function readWalletQrCode(
  request: FastifyRequest,
  id: unknown
): Promise<QrCode | undefined> {
  const held = await readBoundInteraction(request, id);
  if (held.step.name !== WALLET_PRESENTATION_STEP) return undefined;
  const flow =
    held.step.params['device'] === 'other'
      ? await shownWalletFlow(request.server, held)
      : null;
  const code = flow === null ? undefined : walletQrCode(flow.invocationUri);
  if (code === undefined) {
    throw new AlreadyShownError('The current step shows no QR code.');
  }
  return code;
}

/** How a wallet's return leg ended in the interaction its flow is a step of. */
export type WalletReturn =
  /** The browser is signed in; the tab that started the interaction goes on. */
  | {
      readonly kind: 'signed_in';
      readonly transaction: InteractionTransaction & {
        readonly userId: string;
      };
      readonly clientId: string | null;
      readonly verifierProfile: string;
    }
  /**
   * The wallet proved the account and the sign-in owes a further step: nobody
   * is signed in, and the tab that started the interaction shows it.
   */
  | { readonly kind: 'continues' }
  /**
   * The person has to confirm the link: nothing is linked, and the interaction
   * stands where it stood.
   */
  | {
      readonly kind: 'confirm';
      readonly token: string;
      readonly presented: PresentedWalletLink;
    }
  /** The credential is on the account. */
  | { readonly kind: 'linked'; readonly rebound: boolean }
  /** The presentation ended without either: the interaction's page says how. */
  | { readonly kind: 'ended' }
  /** Nothing this browser may finish: the one refusal page. */
  | { readonly kind: 'refused' };

/**
 * What takes a return leg out of the interaction's turn when it has a question
 * for the person: a decision that throws gives the turn back and writes
 * nothing, so the waiting tab's page stays valid.
 */
class LinkConfirmationAsked extends Error {
  readonly asked: Extract<WalletReturn, { readonly kind: 'confirm' }>;

  constructor(asked: Extract<WalletReturn, { readonly kind: 'confirm' }>) {
    super('the link waits for the person to confirm it');
    this.asked = asked;
  }
}

/** How often a return leg asks for a turn another answer holds, and the wait between. */
const RETURN_ATTEMPTS = 5;
const RETURN_RETRY_MS = 200;

/**
 * Complete a same-device presentation on its return leg (ADR-013 D5): in the
 * interaction the flow is a step of, and in no other. The Response Code is
 * spent and the flow is one this browser holds the binder for; here the
 * interaction must be this browser's too (the flow cookie binds it) and must
 * still show this very presentation.
 *
 * The state is written as an answer's is, with the interaction's turn: the
 * waiting tab's own answer may hold it for a moment, and the code is spent, so
 * the leg asks again rather than fail.
 *
 * A browser that cannot finish it, because it left the interaction, started
 * again, or holds another person's session, is a foreign landing in HAIP 1.0
 * §5.1's sense: the parked presentation is dropped, and the refusal says
 * nothing of why.
 *
 * A link takes two calls: the return leg's, which has no `confirmation` and is
 * answered `confirm`, and the confirmation page's post, whose `confirmation`
 * links the credential or drops it. The second passes every check of the
 * first again.
 */
export async function settleWalletReturn(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  returning: { readonly handle: string; readonly flow: WalletLoginFlow },
  mailer: EngineMailer,
  complete: (
    state: WalletState,
    ...round: Parameters<WalletCompletion>
  ) => ReturnType<WalletCompletion>,
  confirmation?: WalletLinkConfirmation
): Promise<WalletReturn> {
  const { handle, flow } = returning;
  const { interactionId } = flow;
  if (interactionId === undefined)
    return refuseReturn(fastify, request, flow, 'no interaction');
  // What the state machine said, for the page: written by `decide`, below.
  const settled: { return: WalletReturn } = { return: { kind: 'refused' } };
  const decide = async (
    state: InteractionState
  ): Promise<InteractionDecision> => {
    if (
      !takesWallet(state) ||
      state.step.name !== WALLET_PRESENTATION_STEP ||
      state.walletFlow?.handle !== handle
    ) {
      throw new InteractionExpiredError();
    }
    const purpose = purposeOf(state);
    const receivedAt = Date.now();
    const moved = await advancePresentation(
      fastify,
      request,
      reply,
      { interactionId, state, mailer },
      'return',
      confirmation
    );
    if (moved.kind === 'confirm') throw new LinkConfirmationAsked(moved);
    // The code is spent and the wallet's response never reached the store:
    // nothing to say yet, and the waiting tab ends at its deadline.
    if (moved.kind === 'pending') throw new InteractionExpiredError();
    if (moved.kind === 'ended') {
      settled.return =
        moved.outcome === 'linked' || moved.outcome === 'rebound'
          ? { kind: 'linked', rebound: moved.outcome === 'rebound' }
          : { kind: 'ended' };
      return atStep(walletResultStep(purpose, moved.outcome));
    }
    const { proof, identifier } = moved;
    const decision = completedDecision(
      reply,
      await complete(state, proof),
      receivedAt,
      identifier
    );
    if (decision.kind !== 'authenticated') {
      settled.return = {
        kind:
          decision.kind === 'step' && decision.step.name !== WALLET_RESULT_STEP
            ? 'continues'
            : 'ended',
      };
      return decision;
    }
    settled.return = {
      kind: 'signed_in',
      // The session's, once the state is written, below.
      transaction: { userId: proof.userId, amr: [] },
      clientId: eventClientIdOf(state),
      verifierProfile: proof.verifierProfile,
    };
    return { ...decision, step: walletResultStep(purpose, 'signed_in') };
  };

  try {
    for (let attempt = 1; attempt <= RETURN_ATTEMPTS; attempt += 1) {
      const { revision } = await readInteractionStep(request, interactionId);
      const result = await answerInteraction(
        request,
        reply,
        { id: interactionId, revision },
        decide
      );
      if (result.kind === 'step') {
        const { signedIn } = result;
        return settled.return.kind === 'signed_in' &&
          signedIn?.userId !== undefined
          ? {
              ...settled.return,
              transaction: { ...signedIn, userId: signedIn.userId },
            }
          : settled.return;
      }
      // Every step a return leg decides is followed by another.
      if (result.kind === 'finished')
        throw new Error('a wallet return leg finished an interaction');
      await new Promise((resolve) => setTimeout(resolve, RETURN_RETRY_MS));
    }
  } catch (error) {
    if (error instanceof LinkConfirmationAsked) return error.asked;
    if (!(error instanceof InteractionExpiredError)) throw error;
    return refuseReturn(
      fastify,
      request,
      flow,
      'not this browser’s interaction any more'
    );
  }
  return refuseReturn(fastify, request, flow, 'the interaction stayed busy');
}

/** Refuse a return this browser may not finish, and drop what the wallet presented. */
async function refuseReturn(
  fastify: FastifyInstance,
  request: FastifyRequest,
  flow: WalletLoginFlow,
  why: string
): Promise<WalletReturn> {
  await discardWalletPresentation(fastify, flow.stateHash);
  fastify.log.warn(
    { ip: request.ip, why },
    'same-device return could not finish its interaction'
  );
  return { kind: 'refused' };
}
