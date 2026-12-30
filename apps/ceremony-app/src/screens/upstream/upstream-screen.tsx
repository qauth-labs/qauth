import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { TryAnotherWay } from '../sign-in/another-way';
import { AddressForm } from '../sign-in/identifier-screen';
import {
  SignInHeading,
  SignInNotice,
  SignInPaths,
  signInVariant,
  StepError,
} from '../sign-in/parts';
import { SignInSlot } from '../sign-in/slots';
import { IDENTIFIER_STEP, offers, UPSTREAM_STEP } from '../sign-in/steps';
import { WALLET_STEP } from '../wallet/steps';

/**
 * The `upstream` step as the current one (#639, #1081): a sign-in the person
 * tried with a provider came back without one. The page says what happened,
 * naming the provider while the read does (`error_provider`, which may be one
 * the list does not show), with the trace id the callback was logged under,
 * and offers what the sign-in's first page does: the address, the providers,
 * "Try another way" and the paths the read lists. Nothing went to the app.
 *
 * It is also the first page of a sign-in, with no error, in a realm that
 * allows neither a password nor a passkey (`signIn.methods`, #1504): no
 * address leads anywhere there, so the read offers none.
 *
 * No message says anything of an account here: each is the same for every
 * account (ADR-017 Decision 4), so `unknown_identity` also stands for an
 * identity whose account cannot sign in through the provider.
 */
export function UpstreamScreen({
  interactionId,
  interaction,
  brand,
}: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives, error } = interaction;
  const provider = interaction.params[UPSTREAM_STEP]?.error_provider?.name;
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading
        variant={signInVariant(interaction)}
        heading={t('ceremony.sign-in.identifier.heading')}
        {...(brand === undefined ? {} : { brand })}
      />
      <SignInNotice notice={interaction.notice} held />
      <StepError
        id="upstream-error"
        interaction={interaction}
        {...errorCopy(t, error, provider)}
      />
      {offers(alternatives, WALLET_STEP) ? (
        <SignInSlot
          name="wallet"
          interactionId={interactionId}
          interaction={interaction}
        />
      ) : null}
      {offers(alternatives, IDENTIFIER_STEP) ? (
        <AddressForm
          interactionId={interactionId}
          interaction={interaction}
          step={IDENTIFIER_STEP}
        />
      ) : null}
      <SignInSlot
        name="upstream"
        interactionId={interactionId}
        interaction={interaction}
      />
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
      <SignInPaths interactionId={interactionId} interaction={interaction} />
    </div>
  );
}

/**
 * What the page says of the step's `error`, with the name of the provider it
 * is about when the read gives one. A code this app does not know gets the
 * sign-in screens' general words.
 */
function errorCopy(
  t: Translator['t'],
  error: Interaction['error'],
  provider: string | undefined
): { readonly title?: string; readonly text?: string } {
  switch (error) {
    case 'provider_declined':
      return {
        title: t('ceremony.upstream.error.title'),
        text:
          provider === undefined
            ? t('ceremony.upstream.error.declined')
            : t('ceremony.upstream.error.declined.named', { provider }),
      };
    case 'provider_error':
      return {
        title: t('ceremony.upstream.error.title'),
        text:
          provider === undefined
            ? t('ceremony.upstream.error.failed')
            : t('ceremony.upstream.error.failed.named', { provider }),
      };
    case 'provider_unavailable':
      return {
        title: t('ceremony.upstream.error.title'),
        text:
          provider === undefined
            ? t('ceremony.upstream.error.unavailable')
            : t('ceremony.upstream.error.unavailable.named', { provider }),
      };
    case 'unknown_identity':
      return {
        title: t('ceremony.upstream.error.title'),
        text:
          provider === undefined
            ? t('ceremony.upstream.error.unknown')
            : t('ceremony.upstream.error.unknown.named', { provider }),
      };
    case 'too_many_requests':
      return {
        title: t('ceremony.sign-in.throttled.title'),
        text: t('ceremony.upstream.error.throttled'),
      };
    case 'service_unavailable':
      return {
        title: t('ceremony.sign-in.unavailable.title'),
        text: t('ceremony.sign-in.unavailable.description'),
      };
    default:
      return {};
  }
}
