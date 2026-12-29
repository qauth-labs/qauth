import { Alert, Button, buttonVariants, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import { qrCodePath } from '../../contract';
import type { ScreenProps } from '../registry';
import { AnswerAlerts, PathForm } from '../sign-in/parts';
import { offers, SIGN_IN_STEP } from '../sign-in/steps';
import {
  WALLET_LINK_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_STEP,
} from './steps';

/**
 * How large the QR code is drawn, in CSS pixels. A presentation request makes
 * a denser code than an authenticator app's, so it is larger.
 */
const QR_CODE_SIZE = 280;

/**
 * "Present a credential" (#620; ADR-013): the `wallet_presentation` step,
 * which waits for the wallet, for a sign-in and for a link. The pending page
 * of `/ui/wallet-login` and `/ui/wallet-link`, moved as it was.
 *
 * - Exactly one way in, by the read's `device`: a link that opens a wallet on
 *   this device, or a QR code a wallet on another one scans. A started
 *   request works for one of them alone, so the page never shows both; "Start
 *   again" goes back to the choice.
 * - The link is personal data: it holds a request that one browser may
 *   answer once, so this app's server never reads it (ADR-019 Decision 6).
 *   It is drawn hidden with no address, and the page's script
 *   (`enhance/wallet.js`) fills it in from the personal read. The QR code is
 *   an image the auth server draws, so it is there without JavaScript.
 * - The script asks the Interaction API how the presentation stands, and
 *   answers the step once there is something to answer. Without it the page
 *   says so and shows the same answer as a button, "Check whether your wallet
 *   has responded".
 * - A request the page cannot show (`presentable` is false) is a matter of
 *   the server's configuration: the page says so, and nothing waits.
 */
export function WalletPresentationScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  const params = interaction.params[WALLET_PRESENTATION_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { alternatives } = interaction;
  const sameDevice = params.device === 'this';
  return (
    <div className="flex flex-col gap-6">
      <Heading level={1}>{t('ceremony.wallet.presentation.heading')}</Heading>
      {!params.presentable ? (
        <Alert variant="error">
          {sameDevice
            ? t('ceremony.wallet.presentation.no-link')
            : t('ceremony.wallet.presentation.no-code')}
        </Alert>
      ) : (
        <>
          {sameDevice ? (
            <div className="flex flex-col gap-3">
              <Text>{t('ceremony.wallet.presentation.open')}</Text>
              {/* oxlint-disable-next-line jsx-a11y/anchor-is-valid -- the script fills its address in, then shows it */}
              <a
                className={buttonVariants({ variant: 'default' })}
                data-wallet-link=""
                hidden
              >
                {t('ceremony.wallet.presentation.open-link')}
              </a>
              <Alert variant="warning" data-wallet-no-link="">
                {t('ceremony.wallet.presentation.needs-script')}
              </Alert>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              <Text>{t('ceremony.wallet.presentation.scan')}</Text>
              <img
                src={qrCodePath(interactionId)}
                alt={t('ceremony.wallet.presentation.qr')}
                width={QR_CODE_SIZE}
                height={QR_CODE_SIZE}
                className="rounded-control border-border h-auto max-w-full border bg-white"
                data-qr-code=""
              />
            </div>
          )}
          <Text role="status">
            {sameDevice
              ? t('ceremony.wallet.presentation.waiting-here')
              : t('ceremony.wallet.presentation.waiting')}
          </Text>
          <StepForm
            interactionId={interactionId}
            interaction={interaction}
            className="flex flex-col gap-3"
            data-answer=""
            data-wallet="waiting"
            data-poll={params.poll_interval}
          >
            <div className="flex flex-col gap-3" data-wallet-check="">
              <Text tone="muted" size="sm">
                {t('ceremony.wallet.presentation.check-hint')}
              </Text>
              <Button type="submit" variant="outline">
                {t('ceremony.wallet.presentation.check')}
              </Button>
            </div>
            <AnswerAlerts />
          </StepForm>
        </>
      )}
      <div className="flex flex-col gap-1">
        {([WALLET_STEP, WALLET_LINK_STEP] as const)
          .filter((step) => offers(alternatives, step))
          .map((step) => (
            <PathForm
              key={step}
              interactionId={interactionId}
              interaction={interaction}
              step={step}
            >
              {t('ceremony.wallet.presentation.start-again')}
            </PathForm>
          ))}
        {offers(alternatives, SIGN_IN_STEP) ? (
          <PathForm
            interactionId={interactionId}
            interaction={interaction}
            step={SIGN_IN_STEP}
          >
            {t('ceremony.wallet.presentation.password')}
          </PathForm>
        ) : null}
        {params.purpose === 'link' ? (
          <CancelForm interactionId={interactionId} interaction={interaction}>
            <Button type="submit" variant="ghost" className="w-full">
              {t('ceremony.wallet.link.cancel')}
            </Button>
          </CancelForm>
        ) : null}
      </div>
    </div>
  );
}
