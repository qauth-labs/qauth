import { Button } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { OrDivider } from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { WALLET_STEP } from './steps';

/**
 * "Sign in with your wallet", above the address form of a sign-in's first
 * page (#620): a plain form that answers the `wallet` step with nothing, which
 * shows that step. The page draws it only while the read offers the step, and
 * the auth server offers it only while the realm can take a wallet's
 * credential (wallet federation on, a verifier profile selected and a
 * credential type set), the same for every account.
 */
export function WalletControl({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      <StepForm
        interactionId={interactionId}
        interaction={{ step: WALLET_STEP, csrf: interaction.csrf }}
      >
        <Button type="submit" variant="outline" className="w-full">
          {t('ceremony.wallet.start')}
        </Button>
      </StepForm>
      <OrDivider />
    </div>
  );
}
