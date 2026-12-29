import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/** What an administrator did to the account. */
export type AdminAccountChange =
  | 'link_copied'
  | 'identifier_changed'
  | 'recovery_codes_removed'
  | 'wallet_unlinked'
  | 'id_jag_subject_linked'
  | 'id_jag_subject_unlinked';

export interface AdminAccountChangeEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  readonly change: AdminAccountChange;
}

/** The subject of the notice for each change. */
export const ADMIN_ACCOUNT_CHANGE_SUBJECTS: Readonly<
  Record<AdminAccountChange, string>
> = Object.freeze({
  link_copied: 'A sign-in link was created for your account',
  identifier_changed: 'The email address of your account was changed',
  recovery_codes_removed: 'Your recovery codes were removed',
  wallet_unlinked: 'A wallet was unlinked from your account',
  id_jag_subject_linked:
    'Your organization’s sign-in was linked to your account',
  id_jag_subject_unlinked:
    'Your organization’s sign-in was unlinked from your account',
});

/** Said when the person may not have asked for the change. */
function NotYou({ brand }: { readonly brand: MailBrand }) {
  return (
    <Paragraph brand={brand}>
      If you did not ask for this, tell the administrator of this service at
      once.
    </Paragraph>
  );
}

/** What the notice says for each change. */
function Body({
  brand,
  change,
}: {
  readonly brand: MailBrand;
  readonly change: AdminAccountChange;
}) {
  switch (change) {
    case 'link_copied':
      return (
        <>
          <Paragraph brand={brand}>
            An administrator of this service created a one-time link that sets
            up or resets how you sign in to the account that uses this email
            address. The administrator handed it out themselves rather than
            mailing it. Whoever opens it can choose the password or passkey of
            the account.
          </Paragraph>
          <NotYou brand={brand} />
        </>
      );
    case 'identifier_changed':
      return (
        <>
          <Paragraph brand={brand}>
            An administrator of this service changed the email address of the
            account that used this address. This address no longer signs in to
            the account and gets no more mail about it.
          </Paragraph>
          <NotYou brand={brand} />
        </>
      );
    case 'recovery_codes_removed':
      return (
        <Paragraph brand={brand}>
          An administrator of this service removed the recovery codes of the
          account that uses this email address. None of them works any longer.
          You can issue a new set on your account page.
        </Paragraph>
      );
    case 'wallet_unlinked':
      return (
        <Paragraph brand={brand}>
          An administrator of this service unlinked a wallet from the account
          that uses this email address. It no longer signs in to the account.
        </Paragraph>
      );
    case 'id_jag_subject_linked':
      return (
        <>
          <Paragraph brand={brand}>
            An administrator of this service linked your identity at your
            organization’s sign-in service to the account that uses this email
            address. Apps your organization lets act for you can now get access
            to this account in your name, without asking you to sign in here.
            How you sign in to the account does not change.
          </Paragraph>
          <NotYou brand={brand} />
        </>
      );
    case 'id_jag_subject_unlinked':
      return (
        <Paragraph brand={brand}>
          An administrator of this service unlinked your identity at your
          organization’s sign-in service from the account that uses this email
          address. Apps your organization lets act for you no longer get access
          to this account in your name.
        </Paragraph>
      );
  }
}

/**
 * The notices of what an administrator did to an account (#1323; ADR-020 §3
 * "Emails"): a sign-in link handed out by the administrator, a changed email
 * address (sent to the old one, which the mail never names the new one of),
 * removed recovery codes, an unlinked wallet, an enterprise identity linked
 * or unlinked (#432). They carry no secret and no link of their own (the frame
 * adds the one to the security log, #693), and a realm cannot switch them off.
 */
export function AdminAccountChangeEmail({
  brand,
  baseUrl,
  change,
}: AdminAccountChangeEmailProps) {
  const subject = ADMIN_ACCOUNT_CHANGE_SUBJECTS[change];
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={subject}
      title={subject}
    >
      <Body brand={brand} change={change} />
    </EngineMailLayout>
  );
}
