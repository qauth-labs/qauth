import {
  createFipaMapper,
  FIPA_SERVES_ALL,
  type FipaChallengeResponse,
  type FipaMapper,
  type FipaRoundContext,
  MAX_INTERACTION_TYPES_SUPPORTED,
  type ReadAnswer,
  STEP_URNS,
  type StepName,
  type StepOffer,
} from '@qauth-labs/server-step-grammar';

import { offerOfStoredStep, type StoredStep } from './interaction-transport';

/**
 * THE FiPA ENDPOINT'S SIDE OF THE STEP GRAMMAR (#665, ADR-017 Decision 3):
 * what the authorization challenge endpoint needs from the grammar library,
 * which the auth server may not import itself.
 *
 * - The client's `interaction_types_supported` is read once, at round 0
 *   ({@link readInteractionTypesSupported}), and kept with the transaction:
 *   the steps it lists that this deployment serves are the ones the engine
 *   may offer ({@link fipaServedSteps}), and the only ones it is answered
 *   with.
 * - An offer of the engine becomes the 403 body through the FiPA mapper
 *   ({@link fipaChallenge}), which keeps only the steps the client listed and
 *   answers `redirect_to_web` for a required step it did not.
 * - An answer of a later round is read against the offer the last 403 was
 *   built from ({@link readFipaAnswer}): only a step that 403 named may be
 *   answered. The engine reads it again against the offer it computes.
 */

/** The FiPA endpoint's mapper: every step ADR-017 lets it serve. */
export const FIPA_MAPPER: FipaMapper = createFipaMapper(FIPA_SERVES_ALL);

/** The longest `interaction_types_supported` the endpoint reads, in bytes of UTF-8 (ADR-017 Decision 3). */
export const INTERACTION_TYPES_SUPPORTED_MAX_BYTES = 1024;

/** The most entries `interaction_types_supported` may list (ADR-017 Decision 3). */
export const INTERACTION_TYPES_SUPPORTED_MAX_ENTRIES =
  MAX_INTERACTION_TYPES_SUPPORTED;

/**
 * The step URNs `value` lists, comma-separated, each trimmed, empty entries
 * dropped, each once; `null` for a value over
 * {@link INTERACTION_TYPES_SUPPORTED_MAX_BYTES} or with more than
 * {@link INTERACTION_TYPES_SUPPORTED_MAX_ENTRIES} entries. A URN no step has
 * is kept and ignored: the mapper offers only steps it knows.
 */
export function readInteractionTypesSupported(value: string): string[] | null {
  if (Buffer.byteLength(value, 'utf8') > INTERACTION_TYPES_SUPPORTED_MAX_BYTES)
    return null;
  const entries = value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (entries.length > INTERACTION_TYPES_SUPPORTED_MAX_ENTRIES) return null;
  return [...new Set(entries)];
}

/**
 * The steps the endpoint can serve the client of `listing`: those this
 * deployment serves that the client listed, in grammar order. The engine's
 * `RoundContext.serves`, so it offers no other and verifies no answer to
 * another.
 */
export function fipaServedSteps(listing: readonly string[]): StepName[] {
  const listed = new Set(listing);
  return FIPA_MAPPER.serves.filter((step) => listed.has(STEP_URNS[step]));
}

/** The name of the FiPA step `stepUrn` names, or `undefined` for any other value. */
export function fipaStepNameOf(stepUrn: string): StepName | undefined {
  return FIPA_MAPPER.serves.find((step) => STEP_URNS[step] === stepUrn);
}

/** Whether `stepUrn` names a step the endpoint can serve the client of `listing`. */
export function isFipaServedStep(
  listing: readonly string[],
  stepUrn: string
): boolean {
  return fipaServedSteps(listing).some((step) => STEP_URNS[step] === stepUrn);
}

/**
 * The endpoint's answer to the engine's `offer`: 403
 * `insufficient_authorization`, whose `auth_session` comes from
 * `context.newAuthSession`, called only for that answer, or 403
 * `redirect_to_web`.
 *
 * @throws StepMappingError for an offer the grammar refuses, or a bot
 *   challenge the client cannot answer (which the engine never offers it)
 */
export function fipaChallenge(
  offer: StepOffer,
  context: FipaRoundContext
): FipaChallengeResponse {
  return FIPA_MAPPER.challenge(offer, context);
}

/**
 * The steps the 403 built from `lastOffer` named in
 * `qauth_interaction_types_offered`, by URN: the ones a later round may
 * answer. None when that offer sent the client to a browser.
 */
export function fipaOfferedSteps(
  lastOffer: StoredStep,
  listing: readonly string[]
): string[] {
  const response = FIPA_MAPPER.challenge(offerOfStoredStep(lastOffer), {
    // Only the steps are read; the issuer and the handle are never sent.
    issuer: 'https://issuer.invalid',
    newAuthSession: () => 'A'.repeat(43),
    interactionTypesSupported: listing,
  });
  return response.body.error === 'insufficient_authorization'
    ? [...response.body.qauth_interaction_types_offered]
    : [];
}

/**
 * Read a later round's answer to `stepUrn` from `form`, the request's form
 * body, against `lastOffer`, the step the last 403 was built from.
 *
 * @throws StepAnswerError `not_offered` for a step that 403 did not name, and
 *   `invalid_answer` for an answer outside the step's schema
 */
export function readFipaAnswer(
  lastOffer: StoredStep,
  listing: readonly string[],
  stepUrn: string,
  form: unknown
): ReadAnswer {
  return FIPA_MAPPER.readAnswer(
    offerOfStoredStep(lastOffer),
    { interactionTypesSupported: listing },
    stepUrn,
    form
  );
}

export type { FipaChallengeResponse };
