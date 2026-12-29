import {
  QR_CODE_LARGEST_SIDE,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';

import { WALLET_LOGIN_POLL_INTERVAL_MS } from '../constants';
import { asksForSetUp } from './authorization-actions';
import { safeCustomSchemeUrl } from './html';
import {
  IDENTIFIER_STEP,
  type InteractionPersonalData,
  type InteractionRecord,
  type InteractionStep,
} from './interaction-record';
import { encodeQrCode, type QrCode } from './qr-code';
import type { StartedWalletFlow } from './wallet-flow-start';
import { readWalletLoginFlow, type WalletLoginFlow } from './wallet-login-flow';

/**
 * THE WALLET STEPS AS THE INTERACTION RECORD HOLDS THEM (#620; ADR-019
 * Decision 6, ADR-013): how each step is built, beside which step a wallet
 * sign-in is offered, and what the browser that owns the interaction may read
 * of the presentation in progress. What an answer does is
 * `wallet-interaction.ts`.
 */

/** The step that asks which account, and where the wallet is. */
export const WALLET_STEP = stepUrn('wallet');
/** The step that confirms a link to the signed-in person's account. */
export const WALLET_LINK_STEP = stepUrn('wallet_link');
/** The step that shows the presentation request and waits for the wallet. */
export const WALLET_PRESENTATION_STEP = stepUrn('wallet_presentation');
/** The step that says how a presentation ended. */
export const WALLET_RESULT_STEP = stepUrn('wallet_result');
/** The path marker back to the sign-in's first step. */
export const SIGN_IN_STEP = stepUrn('sign_in');

/** Every step of a wallet sign-in or a wallet link. */
export const WALLET_STEPS: readonly string[] = Object.freeze([
  WALLET_STEP,
  WALLET_LINK_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
]);

/** What a wallet's credential is for, as the steps say it. */
export type WalletPurpose = 'sign_in' | 'link';

/** How a presentation ended, as the `wallet_result` step says it. */
export type WalletResult =
  | 'signed_in'
  | 'linked'
  | 'rebound'
  | 'conflict'
  | 'rejected'
  | 'expired'
  | 'unavailable';

/**
 * The longest invocation link the personal data carries (the contract's bound
 * of `invocation_uri`). A browser opens no longer one reliably either.
 */
const INVOCATION_URI_MAX_LENGTH = 8192;

/** The `wallet` step: the start of a wallet sign-in. */
export function walletStep(): InteractionStep {
  return { name: WALLET_STEP, params: {}, alternatives: [SIGN_IN_STEP] };
}

/** The `wallet_link` step: the start of a link. */
export function walletLinkStep(): InteractionStep {
  return { name: WALLET_LINK_STEP, params: {}, alternatives: [] };
}

/**
 * Whether the page can show the request: a link it may open, for a wallet on
 * this device; a QR code that holds it, for one on another. A request it
 * cannot show is a configuration outcome, never an error: the page says so and
 * offers to start again.
 */
function presentable(
  started: Pick<StartedWalletFlow, 'invocationUri' | 'sameDevice'>
): boolean {
  return started.sameDevice
    ? started.invocationUri.length <= INVOCATION_URI_MAX_LENGTH &&
        safeCustomSchemeUrl(started.invocationUri) !== undefined
    : walletQrCode(started.invocationUri) !== undefined;
}

/**
 * The QR code of a wallet request, or `undefined` for one that needs a symbol
 * larger than the Interaction API's image may hold (`QR_CODE_LARGEST_SIDE`):
 * more than 1059 bytes, where a request sent by value takes about 700 and one
 * sent by reference fewer.
 */
export function walletQrCode(invocationUri: string): QrCode | undefined {
  const code = encodeQrCode(invocationUri);
  return code === undefined || code.size > QR_CODE_LARGEST_SIDE
    ? undefined
    : code;
}

/** The `wallet_presentation` step of a presentation that just started. */
export function walletPresentationStep(
  purpose: WalletPurpose,
  started: StartedWalletFlow
): InteractionStep {
  return {
    name: WALLET_PRESENTATION_STEP,
    params: {
      purpose,
      device: started.sameDevice ? 'this' : 'other',
      presentable: presentable(started),
      poll_interval: WALLET_LOGIN_POLL_INTERVAL_MS / 1000,
      expires_at: new Date(started.expiresAt).toISOString(),
    },
    alternatives:
      purpose === 'sign_in' ? [WALLET_STEP, SIGN_IN_STEP] : [WALLET_LINK_STEP],
  };
}

/** The `wallet_result` step. A sign-in that did not complete offers the way back. */
export function walletResultStep(
  purpose: WalletPurpose,
  outcome: WalletResult
): InteractionStep {
  return {
    name: WALLET_RESULT_STEP,
    params: { purpose, outcome },
    alternatives:
      purpose === 'sign_in' && outcome !== 'signed_in' ? [SIGN_IN_STEP] : [],
  };
}

const PASSKEY_STEP = stepUrn('webauthn_get');
const UPSTREAM_STEP = stepUrn('upstream');

/**
 * Whether a sign-in with a wallet may stand beside `record`'s step, before
 * asking whether the realm can take a wallet's credential: beside the first
 * step of a sign-in, the identifier step, the passkey-first one or, in a
 * realm that allows neither (#1504), the upstream providers, of an
 * authorization request or of an account interaction. Before anyone is named, so the
 * offer is the same for every account (ADR-017 Decision 4).
 *
 * Never where a wallet sign-in would drop what the interaction holds, or not
 * be what it asks for: a registration, a password reset, a set-up
 * (`qauth_action`, #1108) or an upstream link (#670).
 */
export function mayOfferWallet(record: InteractionRecord): boolean {
  if (record.purpose === 'authorization') {
    if (asksForSetUp(record.request) || record.request.prompt === 'create')
      return false;
  } else if (
    record.purpose !== 'account' ||
    record.request.intent !== 'sign_in'
  ) {
    return false;
  }
  if (
    record.upstreamLink !== undefined ||
    record.transaction.userId !== undefined
  )
    return false;
  const signIn = record.signInTransaction;
  if (
    signIn !== null &&
    (signIn.flow !== undefined ||
      signIn.identifier !== undefined ||
      signIn.subject !== undefined)
  ) {
    return false;
  }
  const { step } = record;
  return (
    step.name === IDENTIFIER_STEP ||
    step.name === UPSTREAM_STEP ||
    // The engine holds the ceremony of every passkey step. With nobody named
    // in its transaction the step is the sign-in's first, whether or not the
    // realm asks for an address beside it (#1504).
    (step.name === PASSKEY_STEP &&
      (step.alternatives.includes(IDENTIFIER_STEP) || signIn !== null))
  );
}

/** The most alternatives a step lists (the contract; `interactionStepSchema`). */
const MAX_ALTERNATIVES = 15;

/** `step` with the wallet sign-in beside it, once. */
export function withWallet(step: InteractionStep): InteractionStep {
  if (
    step.alternatives.includes(WALLET_STEP) ||
    step.alternatives.length >= MAX_ALTERNATIVES
  ) {
    return step;
  }
  return { ...step, alternatives: [...step.alternatives, WALLET_STEP] };
}

/**
 * The live presentation `record`'s `wallet_presentation` step shows: the flow
 * its handle names, of the interaction's realm, before its end. `null` once it
 * ended, and at every other step.
 */
export async function shownWalletFlow(
  fastify: FastifyInstance,
  record: Pick<InteractionRecord, 'step' | 'walletFlow' | 'realmId'>
): Promise<WalletLoginFlow | null> {
  if (
    record.step.name !== WALLET_PRESENTATION_STEP ||
    record.walletFlow === undefined
  )
    return null;
  const flow = await readWalletLoginFlow(fastify, record.walletFlow.handle);
  if (
    flow === null ||
    flow.realmId !== record.realmId ||
    flow.expiresAt <= Date.now()
  )
    return null;
  return flow;
}

/**
 * The personal data of a `wallet_presentation` step: the link that opens the
 * wallet, for a wallet on this device and a request the page may show. The
 * record never holds it: the link carries the request's one-time `state`, and
 * it is read from the flow, which ends with the presentation.
 */
export async function walletPresentationPersonal(
  fastify: FastifyInstance,
  record: Pick<InteractionRecord, 'step' | 'walletFlow' | 'realmId'>
): Promise<InteractionPersonalData> {
  const { params } = record.step;
  if (params['device'] !== 'this' || params['presentable'] !== true) return {};
  const flow = await shownWalletFlow(fastify, record);
  return flow === null ? {} : { invocation_uri: flow.invocationUri };
}
