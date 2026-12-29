import type { WalletResultParams } from '@qauth-labs/shared-interaction-client';
import { Alert, Button, Heading } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { AnswerAlerts, PathForm } from '../sign-in/parts';
import { offers, SIGN_IN_STEP } from '../sign-in/steps';
import { WALLET_RESULT_STEP } from './steps';

/** The words of an outcome: its heading, what it means, and the button that goes on. */
interface ResultWords {
  readonly heading: string;
  readonly message: string;
  readonly next: string;
}

/**
 * The words of `outcome`. A refused sign-in says one sentence for every
 * reason: a declined credential, an issuer the realm does not trust, an
 * account that does not exist (ADR-009 §1). An outcome this app does not know
 * reads as a refusal, which is what a page may say about anything that is not
 * a success.
 */
function resultWords(
  t: Translator['t'],
  { purpose, outcome }: WalletResultParams
): ResultWords {
  const link = purpose === 'link';
  switch (outcome) {
    case 'signed_in':
      return {
        heading: t('ceremony.wallet.result.signed-in.heading'),
        message: t('ceremony.wallet.result.signed-in.message'),
        next: t('ceremony.wallet.result.continue'),
      };
    case 'linked':
      return {
        heading: t('ceremony.wallet.result.linked.heading'),
        message: t('ceremony.wallet.result.linked.message'),
        next: t('ceremony.wallet.result.continue'),
      };
    case 'rebound':
      return {
        heading: t('ceremony.wallet.result.linked.heading'),
        message: t('ceremony.wallet.result.rebound.message'),
        next: t('ceremony.wallet.result.continue'),
      };
    case 'conflict':
      return {
        heading: t('ceremony.wallet.result.conflict.heading'),
        message: t('ceremony.wallet.result.conflict.message'),
        next: t('ceremony.wallet.result.continue'),
      };
    case 'unavailable':
      return {
        heading: link
          ? t('ceremony.wallet.result.unavailable.link-heading')
          : t('ceremony.wallet.result.unavailable.heading'),
        message: t('ceremony.wallet.result.unavailable.message'),
        next: t('ceremony.wallet.result.continue'),
      };
    case 'expired':
      return {
        heading: link
          ? t('ceremony.wallet.result.expired.link-heading')
          : t('ceremony.wallet.result.expired.heading'),
        message: link
          ? t('ceremony.wallet.result.expired.link-message')
          : t('ceremony.wallet.result.expired.message'),
        next: t('ceremony.wallet.result.try-again'),
      };
    default:
      return {
        heading: link
          ? t('ceremony.wallet.result.rejected.link-heading')
          : t('ceremony.wallet.result.rejected.heading'),
        message: link
          ? t('ceremony.wallet.result.rejected.link-message')
          : t('ceremony.wallet.result.rejected.message'),
        next: t('ceremony.wallet.result.try-again'),
      };
  }
}

/** The outcomes that did what the person asked. */
const DONE: ReadonlySet<string> = new Set(['signed_in', 'linked', 'rebound']);

/**
 * How a wallet's presentation ended (#620): the `wallet_result` step, in the
 * tab that started it. The ending pages of `/ui/wallet-login` and
 * `/ui/wallet-link`, moved as they were.
 *
 * One button answers the step, and the auth server decides where it leads:
 * on to the app, back to the account page, or to a new try. After a sign-in
 * the wallet completed in a tab of its own, nothing is left to ask, so the
 * page's script presses the button itself, once (`data-wallet="done"`). It has
 * no other step beside it, so it can be cancelled: when the new session has
 * ended since, the answer is refused, and only a cancel leads on.
 */
export function WalletResultScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  const params = interaction.params[WALLET_RESULT_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { heading, message, next } = resultWords(t, params);
  return (
    <div className="flex flex-col gap-6">
      <Heading level={1}>{heading}</Heading>
      <Alert variant={DONE.has(params.outcome) ? 'success' : 'error'}>
        {message}
      </Alert>
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
        data-answer=""
        {...(params.outcome === 'signed_in' ? { 'data-wallet': 'done' } : {})}
      >
        <AnswerAlerts />
        <Button type="submit">{next}</Button>
      </StepForm>
      {offers(interaction.alternatives, SIGN_IN_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={SIGN_IN_STEP}
        >
          {t('ceremony.wallet.result.password')}
        </PathForm>
      ) : null}
      {params.outcome === 'signed_in' ? (
        <CancelForm interactionId={interactionId} interaction={interaction}>
          <Button type="submit" variant="ghost" className="w-full">
            {t('ceremony.wallet.result.cancel')}
          </Button>
        </CancelForm>
      ) : null}
    </div>
  );
}
