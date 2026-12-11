import type { ComponentType } from 'react';

import type { ScreenProps } from '../registry';

/**
 * The places on the sign-in screens that other screens fill:
 *
 * - `wallet`: the button that starts a sign-in with a wallet, above the
 *   identifier form, once wallet sign-in moves onto the ceremony app (#620);
 * - `upstream`: the realm's upstream identity providers, one button each,
 *   under the form, while the read offers the `upstream` step.
 *
 * A slot with no component renders nothing.
 */
export type SignInSlotName = 'wallet' | 'upstream';

export const SIGN_IN_SLOTS: ReadonlyMap<SignInSlotName, ComponentType<ScreenProps>> = new Map<
  SignInSlotName,
  ComponentType<ScreenProps>
>([]);

/** The component that fills `name`, given the screen's props, or nothing. */
export function SignInSlot({ name, ...props }: ScreenProps & { readonly name: SignInSlotName }) {
  const Filling = SIGN_IN_SLOTS.get(name);
  return Filling === undefined ? null : (
    <div data-slot={name}>
      <Filling {...props} />
    </div>
  );
}
