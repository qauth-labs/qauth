import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/** The subject of the notice. */
export const ACCOUNT_DELETED_SUBJECT = 'Your account was deleted';

export interface AccountDeletedEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
}

/**
 * "Your account was deleted" (#692; ADR-020 §3, Emails): the person deleted
 * their own account through the account API, after a fresh sign-in with its
 * strongest factor and a typed confirmation. It is the last mail about the
 * account, goes to the contact address it had, and no realm switches it
 * off. It carries no link and no secret: there is no account left to open,
 * and whoever did not delete it asks the service's administrator for help.
 */
export function AccountDeletedEmail({ brand, baseUrl }: AccountDeletedEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={ACCOUNT_DELETED_SUBJECT}
      title={ACCOUNT_DELETED_SUBJECT}
    >
      <Paragraph brand={brand}>
        The account that used this email address was just deleted, with its sign-in methods and the
        access it gave to apps. It was signed out everywhere and cannot be restored. This is the
        last email about it.
      </Paragraph>
      <Paragraph brand={brand}>
        If you deleted the account, there is nothing else to do. If you did not, someone else signed
        in to it: tell the administrator of this service at once.
      </Paragraph>
    </EngineMailLayout>
  );
}
