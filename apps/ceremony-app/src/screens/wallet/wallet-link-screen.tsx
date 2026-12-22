import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';

/**
 * "Link a wallet credential" (#620; ADR-009 §5): the `wallet_link` step, which
 * adds a wallet's credential to the account the browser is signed in to. The
 * page the auth server drew at `/ui/wallet-link`, moved as it was.
 *
 * It asks for no account: the account is the session's. A link works only
 * with a wallet on this device (ADR-013, amended 2026-11-07), so there is one
 * button, and the page says what to do with a wallet elsewhere. "Cancel" ends
 * the interaction and goes back to the account page. Works without
 * JavaScript.
 */
export function WalletLinkScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.wallet.link.heading')}</Heading>
        <Text tone="muted">{t('ceremony.wallet.link.lead')}</Text>
        <Text tone="muted" size="sm">
          {t('ceremony.wallet.link.signed-in')}
        </Text>
      </div>
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
      >
        <Button type="submit" name="device" value="this">
          {t('ceremony.wallet.device.this')}
        </Button>
        <Text tone="muted" size="sm">
          {t('ceremony.wallet.link.device-hint')}
        </Text>
      </StepForm>
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.wallet.link.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}
