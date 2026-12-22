import { Button, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { FactorScreen } from '../reset/factor-screen';
import { isFactorWithoutSwitch } from '../reset/steps';
import { drawnMethods, TryAnotherWay } from '../sign-in/another-way';
import { AddressForm } from '../sign-in/identifier-screen';
import {
  AddAccountForm,
  PathForm,
  SignInHeading,
  SignInNotice,
  signInVariant,
  StepError,
} from '../sign-in/parts';
import { SignInSlot } from '../sign-in/slots';
import {
  IDENTIFIER_STEP,
  offers,
  PASSWORD_RESET_STEP,
  REGISTER_STEP,
  UPSTREAM_STEP,
} from '../sign-in/steps';
import { WALLET_STEP } from '../wallet/steps';
import { OrDivider, PasskeyGetControl } from './passkey-control';
import { isPasskeyFirst } from './steps';

/**
 * The `webauthn_get` step's screens (#652): the passkey-first sign-in page,
 * the page that asks an account for its passkey, and the reset's factor page
 * (`reset/factor-screen.tsx`, #645), by what the read offers beside the step.
 */
export function PasskeyGetScreen(props: ScreenProps) {
  const { interaction } = props;
  if (isPasskeyFirst(interaction)) return <PasskeyFirstScreen {...props} />;
  if (isFactorWithoutSwitch(interaction) && drawnMethods(interaction).length > 0) {
    return <FactorScreen {...props} />;
  }
  return <PasskeyScreen {...props} />;
}

/**
 * The first sign-in page of a realm with passkeys on (#651, #652; ADR-020
 * §3): the engine's first response with no `login_hint`, the same for every
 * account. "Use a passkey" first, then the address form, whose field offers
 * the browser's passkeys in its autofill (`autocomplete="username webauthn"`,
 * conditional mediation); the password follows the address, as on the
 * identifier page. Below them, the ways the read offers: the upstream
 * providers, "Try another way" (a recovery code), "Forgot password?",
 * "Create account" and "Use another account".
 *
 * Without JavaScript, or in a browser without WebAuthn, the passkey button
 * and the "or" under it are not shown: the page is the identifier page.
 */
function PasskeyFirstScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading
        variant={signInVariant(interaction)}
        heading={t('ceremony.sign-in.identifier.heading')}
      />
      <SignInNotice notice={interaction.notice} held />
      {offers(alternatives, WALLET_STEP) ? (
        <SignInSlot name="wallet" interactionId={interactionId} interaction={interaction} />
      ) : null}
      <StepError
        id="passkey-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? t('ceremony.factor.error.passkey')
            : undefined
        }
      />
      <PasskeyGetControl
        interactionId={interactionId}
        interaction={interaction}
        way="another-way"
        note={false}
      >
        <OrDivider />
      </PasskeyGetControl>
      <AddressForm interactionId={interactionId} interaction={interaction} step={IDENTIFIER_STEP} />
      {offers(alternatives, UPSTREAM_STEP) ? (
        <SignInSlot name="upstream" interactionId={interactionId} interaction={interaction} />
      ) : null}
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
      <div className="flex flex-col gap-1">
        {offers(alternatives, PASSWORD_RESET_STEP) ? (
          <PathForm
            interactionId={interactionId}
            interaction={interaction}
            step={PASSWORD_RESET_STEP}
          >
            {t('ceremony.sign-in.password-reset')}
          </PathForm>
        ) : null}
        {offers(alternatives, REGISTER_STEP) ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={REGISTER_STEP}>
            {t('ceremony.sign-in.register')}
          </PathForm>
        ) : null}
        <AddAccountForm interactionId={interactionId} interaction={interaction} />
      </div>
    </div>
  );
}

/**
 * The page that asks an account for its passkey (#651, #652): after a
 * password on an account that holds one (the downgrade rule), and after a
 * recovery code bound a new passkey in place of a lost one (#655), when the
 * sign-in completes only with it.
 *
 * Who is signing in is personal data, so the line that names the account is
 * drawn hidden and the sign-in script fills it in. "Not you? Sign out" is the
 * identifier step offered beside this one, the account switch (#964); a
 * sign-in the app asked for again offers "Use another account" beside it. "Try
 * another way" lists what the read offers: a recovery code, the account's
 * authenticator app. Where the read offers no other way, "Cancel sign-in"
 * ends the interaction, so a passkey that does not work never leaves the
 * person stuck, with JavaScript or without.
 *
 * A refused assertion comes back as `invalid_credentials`, which names no
 * account and says nothing about why.
 */
function PasskeyScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const { alternatives } = interaction;
  const switches = offers(alternatives, IDENTIFIER_STEP);
  const others = drawnMethods(interaction).length > 0;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <SignInHeading
          variant={signInVariant(interaction)}
          heading={t('ceremony.passkey.heading')}
        />
        <Text tone="muted">{t('ceremony.passkey.lead')}</Text>
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.sign-in.password.account', {
            account: () => <strong className="wrap-anywhere" data-personal="identifier" />,
          })}
        </Text>
        {switches ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={IDENTIFIER_STEP}>
            {t('ceremony.sign-in.not-you')}
          </PathForm>
        ) : null}
        <AddAccountForm interactionId={interactionId} interaction={interaction} />
      </div>
      <StepError
        id="passkey-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? t('ceremony.factor.error.passkey')
            : undefined
        }
      />
      <PasskeyGetControl
        interactionId={interactionId}
        interaction={interaction}
        way={others ? 'another-way' : 'cancel'}
      />
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
      {others ? null : (
        <CancelForm interactionId={interactionId} interaction={interaction}>
          <Button type="submit" variant="ghost" className="w-full">
            {t('ceremony.passkey.cancel')}
          </Button>
        </CancelForm>
      )}
    </div>
  );
}
