import { Button, FormField, Heading, Input, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { TryAnotherWay } from '../sign-in/another-way';
import { AddAccountForm, PathForm, SignInNotice } from '../sign-in/parts';
import { offers, SIGN_IN_STEP } from '../sign-in/steps';

/** The longest account name the step takes (`wallet`'s `login_hint`). */
const ACCOUNT_MAX_LENGTH = 320;

/**
 * "Sign in with your wallet" (#620; ADR-013, ADR-009 §1): the `wallet` step.
 * The page the auth server drew at `/ui/wallet-login`, moved as it was; the
 * federation beta redesigns it.
 *
 * - One field, the account the person means, an address or a username: a
 *   wallet's credential names no account of its own. The page says nothing
 *   about whether the account exists.
 * - Two submit buttons of the one form, named `device`: the button pressed is
 *   the choice of where the wallet is, so it works without JavaScript. The
 *   first one, which Enter in the field presses, is the wallet on another
 *   device: it cannot strand a person on a device with no wallet.
 *
 * The person reaches it from the sign-in's first page, and "Sign in another
 * way" goes back there. In a realm that allows wallet sign-in alone
 * (`signIn.methods`, #1504) it is that first page: no way back, and what the
 * read offers beside it, a notice included, is shown here.
 */
export function WalletScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.wallet.heading')}</Heading>
        <Text tone="muted">{t('ceremony.wallet.lead')}</Text>
      </div>
      <SignInNotice notice={interaction.notice} />
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
      >
        <FormField
          label={t('ceremony.wallet.account.label')}
          htmlFor="wallet-account"
        >
          <Input
            id="wallet-account"
            name="login_hint"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            required
            maxLength={ACCOUNT_MAX_LENGTH}
            aria-describedby="wallet-account-hint"
          />
          <Text tone="muted" size="sm" id="wallet-account-hint">
            {t('ceremony.wallet.account.hint')}
          </Text>
        </FormField>
        <Button type="submit" name="device" value="other">
          {t('ceremony.wallet.device.other')}
        </Button>
        <Button type="submit" name="device" value="this" variant="outline">
          {t('ceremony.wallet.device.this')}
        </Button>
        <Text tone="muted" size="sm">
          {t('ceremony.wallet.device.hint')}
        </Text>
      </StepForm>
      {offers(interaction.alternatives, SIGN_IN_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={SIGN_IN_STEP}
        >
          {t('ceremony.wallet.another-way')}
        </PathForm>
      ) : null}
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
      <AddAccountForm interactionId={interactionId} interaction={interaction} />
    </div>
  );
}
