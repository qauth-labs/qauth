import { stepUrn } from '@qauth-labs/shared-interaction-contract';

import { asksForSetUp } from './authorization-actions';
import { InvalidAnswerError } from './interaction-errors';
import {
  IDENTIFIER_STEP,
  type InteractionRecord,
  type InteractionRequest,
  type InteractionStep,
  SELECT_ACCOUNT_STEP,
} from './interaction-record';
import { WALLET_STEPS } from './wallet-steps';

/**
 * THE USER SWITCH'S SIGNALS (#619, #548, #964): which steps of an
 * authorization request's interaction offer "Not you?" and "Use another
 * account", and how an answer asks for one. The switch itself is
 * `switchInteractionUser` (`interaction.ts`), which the Interaction API's
 * answer route calls (`routes/interaction-api.ts`).
 *
 * - `identifier`, "Not you?": beside every step once its screen can show an
 *   account, as the `identifier` step's contract says: beside a sign-in's
 *   step once the engine's transaction holds an identifier or a subject,
 *   beside every step after someone signed in during the interaction, and
 *   beside the consent, which is for the signed-in user. Never beside the
 *   identifier step itself, nor beside a step of a registration or a password
 *   reset (the engine transaction's `flow`). The switch ends the sessions of
 *   the account the screen shows (#896, #964; `switchInteractionUser`).
 * - `add_account`, "Use another account": beside every step of a sign-in the
 *   request asks for again over a browser that was already signed in
 *   ({@link asksForSignInAgain}), its identifier step and the steps after
 *   the sign-in included, and beside every consent, which is for a signed-in
 *   user, as the `add_account` path marker's contract says. The ceremony app reads it among the identifier step's
 *   alternatives as the signal for its re-authentication variant. It ends no
 *   session.
 *
 * Neither is offered on an interaction of another purpose, nor beside the
 * account chooser (which offers "Use another account" as its own
 * `identifier` alternative), the `upstream_link` choice, the bot challenge
 * (which the step grammar offers alone) or the passkey creation (where
 * `identifier` is a passkey sign-up's email path), nor on a sign-in
 * to link an upstream account (#670), a request that asks for a set-up
 * (`qauth_action`, #1108) or a registration (`prompt=create`, #640): a
 * switch starts the request's sign-in again from nothing, and would drop what
 * those interactions hold.
 *
 * Before a first factor succeeds, a step's alternatives are the same for
 * every account (ADR-017 Decision 4): these read the request, the session the
 * interaction carried in and whether the transaction holds an identifier,
 * which it holds for any identifier the person gave, known or not; never the
 * account. They follow the engine's own alternatives, `identifier` then
 * `add_account`, each once, within the contract's fifteen.
 *
 * {@link withSwitchAlternatives} is applied wherever an interaction's step is
 * written (`interaction.ts`: its start, and every answer's next state, which
 * covers the engine's restart after `transaction_ended` and an upstream
 * provider's callback), so every way a sign-in step reaches the record offers
 * the same signals.
 */

/** The alternative a user switch is asked for with (#548). */
export type InteractionSwitchSignal = 'identifier' | 'add_account';

/** The `add_account` path marker (`urn:qauth:ia:add_account:v1-rc.0`, #548). */
export const ADD_ACCOUNT_STEP = stepUrn('add_account');

/** The step name of each signal. */
const SIGNAL_STEPS: Readonly<Record<InteractionSwitchSignal, string>> =
  Object.freeze({
    identifier: IDENTIFIER_STEP,
    add_account: ADD_ACCOUNT_STEP,
  });

/** The most alternatives a step lists (the contract; `interactionStepSchema`). */
const MAX_ALTERNATIVES = 15;

/** The consent step (#629). */
const CONSENT_STEP = stepUrn('consent');

/**
 * The steps that offer no switch of these rules: the account chooser (#658),
 * which offers its own, the choice of what an upstream identity joins (#670),
 * which only an interaction that holds an upstream link shows, and the bot
 * challenge (#643), which the step grammar offers alone (ADR-017 Decision 4,
 * `bot_challenge_not_alone`): the step it interrupts resumes after it, and
 * offers the switch again. And the passkey creation (#651, #655): beside it
 * an `identifier` alternative is a passkey sign-up's way back to an email
 * address, and the pages read it so, so a switch
 * there would turn the enrolment after a sign-in, or the passkey a recovery
 * code binds, into a sign-up page. And the wallet steps (#620): nobody is
 * named before the wallet answers, and their own way back is `sign_in`.
 */
const NO_SWITCH_STEPS: readonly string[] = Object.freeze([
  SELECT_ACCOUNT_STEP,
  stepUrn('upstream_link'),
  stepUrn('captcha'),
  stepUrn('webauthn_create'),
  ...WALLET_STEPS,
]);

/** The signal an answer's `type` names, if it names one. */
export function switchSignalOf(
  type: unknown
): InteractionSwitchSignal | undefined {
  if (type === IDENTIFIER_STEP) return 'identifier';
  if (type === ADD_ACCOUNT_STEP) return 'add_account';
  return undefined;
}

/**
 * Whether a sign-in is one the request asks for again over a browser that is
 * already signed in: the interaction carries that browser's session in
 * (`carriedSession`, #964). On an authorization request's interaction that
 * means the step-up gate asked for a fresh sign-in (`prompt=login`,
 * `max_age`, a dangerous scope, a `native_backend` client;
 * `decideAuthorization`): `/oauth/authorize` and a finished interaction start
 * a sign-in for a signed-in browser for nothing else, save for a link
 * (`linking`, #670), a set-up (`qauth_action`, #1108) and a registration
 * (`prompt=create`, #640), which are not that, and the account chooser
 * (`prompt=select_account`, #658), which carries no session in and whose
 * sign-in is not one asked for again.
 */
export function asksForSignInAgain(input: {
  readonly request: Pick<InteractionRequest, 'prompt' | 'qauth_action'>;
  readonly carried: boolean;
  readonly linking: boolean;
}): boolean {
  const { request } = input;
  return (
    input.carried &&
    !input.linking &&
    !asksForSetUp(request) &&
    request.prompt !== 'create' &&
    request.prompt !== 'select_account'
  );
}

/** The switch signals the rules offer beside `record`'s step, in their order. */
export function switchSignalsOf(
  record: InteractionRecord
): InteractionSwitchSignal[] {
  if (record.purpose !== 'authorization') return [];
  const { request, step, signInTransaction: signIn } = record;
  if (
    record.upstreamLink !== undefined ||
    asksForSetUp(request) ||
    request.prompt === 'create'
  ) {
    return [];
  }
  if (NO_SWITCH_STEPS.includes(step.name)) return [];
  // A registration (#640) or a password reset (#642): no account to leave.
  if (signIn !== null && signIn.flow !== undefined) return [];
  // The consent is for a signed-in user (#628), whether the browser carried
  // the session in or signed in during the interaction: "Not you?" leaves
  // that account, "Use another account" keeps it signed in.
  if (step.name === CONSENT_STEP) return ['identifier', 'add_account'];
  const signals: InteractionSwitchSignal[] = [];
  // Someone signed in during the interaction, or the sign-in in progress
  // holds an identifier or a subject: the screen can show an account. Before
  // a first factor that is any identifier the person gave, known or not.
  const showsAccount =
    record.transaction.userId !== undefined ||
    (signIn !== null &&
      (signIn.identifier !== undefined || signIn.subject !== undefined));
  if (step.name !== IDENTIFIER_STEP && showsAccount) signals.push('identifier');
  // A sign-in asked for again: beside each of its steps, and beside a step
  // after it in the interaction.
  if (
    asksForSignInAgain({
      request,
      carried: record.carriedSession !== undefined,
      linking: false,
    })
  ) {
    signals.push('add_account');
  }
  return signals;
}

/**
 * `record`'s step with the switch signals the rules offer beside it
 * ({@link switchSignalsOf}), after the alternatives it lists: each once, and
 * no more than the contract's fifteen. The step itself when there is nothing
 * to add.
 */
export function withSwitchAlternatives(
  record: InteractionRecord
): InteractionStep {
  const { step } = record;
  const added = switchSignalsOf(record)
    .map((signal) => SIGNAL_STEPS[signal])
    .filter((name) => name !== step.name && !step.alternatives.includes(name));
  const room = MAX_ALTERNATIVES - step.alternatives.length;
  if (added.length === 0 || room <= 0) return step;
  return {
    ...step,
    alternatives: [...step.alternatives, ...added.slice(0, room)],
  };
}

/**
 * The switch signals `record`'s current step offers: those the rules offer
 * that it lists, and, beside the account chooser (#658), "Use another
 * account", the `identifier` step it lists. An `identifier` answer to any
 * other step is an ordinary answer: to the identifier step itself, or to the
 * one a passkey-first round offers beside the passkey (#651).
 */
export function offeredSwitchSignals(
  record: InteractionRecord
): InteractionSwitchSignal[] {
  if (record.purpose !== 'authorization') return [];
  const listed = (signal: InteractionSwitchSignal) =>
    record.step.alternatives.includes(SIGNAL_STEPS[signal]);
  if (record.step.name === SELECT_ACCOUNT_STEP)
    return listed('identifier') ? ['identifier'] : [];
  return switchSignalsOf(record).filter(listed);
}

/**
 * Check the members of an answer that asks for a switch: `type` and `csrf`,
 * and for `identifier`, a `login_hint`, which is ignored (a "Not you?" button
 * that needs no JavaScript sends none; a client that follows the step's
 * published answer sends one). Nothing else.
 *
 * @throws InvalidAnswerError for any other member, or a `login_hint` that is
 *   no string
 */
export function checkSwitchAnswer(
  fields: unknown,
  via: InteractionSwitchSignal
): void {
  if (typeof fields !== 'object' || fields === null || Array.isArray(fields)) {
    throw new InvalidAnswerError('a switch is an object');
  }
  for (const [name, value] of Object.entries(fields)) {
    if (name === 'type' || name === 'csrf') continue;
    if (
      via === 'identifier' &&
      name === 'login_hint' &&
      typeof value === 'string'
    )
      continue;
    throw new InvalidAnswerError(
      'a switch carries its type and its CSRF value'
    );
  }
}
