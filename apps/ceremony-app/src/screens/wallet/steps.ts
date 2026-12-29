import type {
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/** Starting a sign-in with a wallet (#620): which account, and where the wallet is. */
export const WALLET_STEP = 'urn:qauth:ia:wallet:v1-rc.0' satisfies StepName;
/** Adding a wallet credential to the signed-in person's account (#620). */
export const WALLET_LINK_STEP =
  'urn:qauth:ia:wallet_link:v1-rc.0' satisfies StepName;
/** Waiting for the wallet to present a credential (#620). */
export const WALLET_PRESENTATION_STEP =
  'urn:qauth:ia:wallet_presentation:v1-rc.0' satisfies StepName;
/** How a wallet's presentation ended (#620). */
export const WALLET_RESULT_STEP =
  'urn:qauth:ia:wallet_result:v1-rc.0' satisfies StepName;

/** Whether the read's step belongs to a link, rather than to a sign-in: its pages have their own title. */
export function isWalletLink({
  step,
  params,
}: Pick<Interaction, 'step' | 'params'>): boolean {
  if (step === WALLET_LINK_STEP) return true;
  if (step === WALLET_PRESENTATION_STEP) {
    return params[WALLET_PRESENTATION_STEP]?.purpose === 'link';
  }
  return (
    step === WALLET_RESULT_STEP &&
    params[WALLET_RESULT_STEP]?.purpose === 'link'
  );
}
