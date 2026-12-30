import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/** Which of the account's addresses the person changed (#690). */
export type ChangedAddressUse = 'sign_in' | 'contact';

export interface AddressChangedEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  readonly use: ChangedAddressUse;
}

/** The subject of the notice, by the address that changed. */
export const ADDRESS_CHANGED_SUBJECTS: Readonly<
  Record<ChangedAddressUse, string>
> = Object.freeze({
  sign_in: 'The email address of your account was changed',
  contact: 'The contact address of your account was changed',
});

/**
 * "Your address was changed" (#690; ADR-020 §3, Emails): the person changed
 * the address their account signs in with, or its contact address, through
 * the account API, after a fresh sign-in and a code mailed to the new
 * address. It goes to the old address, and no realm switches it off. It
 * names neither address and carries no secret and no link of its own: whoever did not
 * make the change can no longer sign in with this address, and asks the
 * service's administrator for help.
 */
export function AddressChangedEmail({
  brand,
  baseUrl,
  use,
}: AddressChangedEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={ADDRESS_CHANGED_SUBJECTS[use]}
      title={ADDRESS_CHANGED_SUBJECTS[use]}
    >
      {use === 'sign_in' ? (
        <Paragraph brand={brand}>
          The email address that the account using this address signs in with
          was just changed to another address. This address no longer signs in
          to the account and gets no more mail about it, and the account was
          signed out everywhere else.
        </Paragraph>
      ) : (
        <Paragraph brand={brand}>
          The contact address of the account that used this address was just
          changed to another address. This address gets no more security notices
          about the account.
        </Paragraph>
      )}
      <Paragraph brand={brand}>
        If you made this change, there is nothing else to do. If you did not,
        someone else may have signed in to your account: tell the administrator
        of this service at once.
      </Paragraph>
    </EngineMailLayout>
  );
}
