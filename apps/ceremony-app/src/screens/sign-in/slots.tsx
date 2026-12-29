import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ComponentType } from 'react';

import {
  OrDivider,
  PasskeyCreateControl,
  PasskeyGetControl,
} from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { WEBAUTHN_CREATE_STEP } from '../sign-up/steps';
import { UpstreamControl } from '../upstream/upstream-control';
import { WalletControl } from '../wallet/wallet-control';
import { IDENTIFIER_STEP, offers } from './steps';

/**
 * The places on the sign-in screens that other screens fill:
 *
 * - `wallet`: the button that starts a sign-in with a wallet, above the
 *   identifier form, while the read offers the `wallet` step (#620);
 * - `upstream`: the realm's upstream identity providers, one button each,
 *   under the form, while the read offers the `upstream` step, and on that
 *   step's own page (#639);
 * - `passkey`: the passkey control of the passkey screens (#652): the one
 *   that creates the account with a passkey, above the address form of a
 *   registration's passkey-first offer (#655), and the one that uses the
 *   account's passkey on a password reset's factor page (#645). Without
 *   JavaScript or WebAuthn, the first page offers the address alone, the
 *   second the other ways, each with a note that says so.
 */
export type SignInSlotName = 'wallet' | 'upstream' | 'passkey';

/** The `passkey` slot's filling, by the step the page shows. */
function PasskeySlot({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const asksAddress = offers(interaction.alternatives, IDENTIFIER_STEP);
  return interaction.step === WEBAUTHN_CREATE_STEP ? (
    <PasskeyCreateControl
      interactionId={interactionId}
      interaction={interaction}
      way={asksAddress ? 'address' : 'register'}
      submit={t('ceremony.passkey.create.register')}
      nickname={false}
    >
      {asksAddress ? <OrDivider /> : null}
    </PasskeyCreateControl>
  ) : (
    <PasskeyGetControl
      interactionId={interactionId}
      interaction={interaction}
      way="another-way"
    />
  );
}

export const SIGN_IN_SLOTS: Readonly<
  Record<SignInSlotName, ComponentType<ScreenProps>>
> = {
  wallet: WalletControl,
  upstream: UpstreamControl,
  passkey: PasskeySlot,
};

/** The component that fills `name`, given the screen's props. */
export function SignInSlot({
  name,
  ...props
}: ScreenProps & { readonly name: SignInSlotName }) {
  const Filling = SIGN_IN_SLOTS[name];
  return (
    <div data-slot={name}>
      <Filling {...props} />
    </div>
  );
}
