import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, LinkButton, Paragraph } from './layout';

/** What the link does: set up how the person signs in, or choose a new password. */
export type AccountLinkKind = 'setup' | 'reset';

export interface AccountLinkEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  readonly kind: AccountLinkKind;
  /** The one-time link, on the realm's auth server. */
  readonly linkUrl: string;
  /** How long the link stays valid, as prose. */
  readonly expiresIn: string;
}

/**
 * The link an administrator sent to an account (#1323; ADR-020 §3 "Emails"):
 * a one-time link, mailed only to the account's own contact address, that
 * sets up how the person signs in or lets them choose a new password. The
 * mail names no person and no admin: whoever holds the mailbox holds the
 * link. A realm cannot switch it off.
 */
export function AccountLinkEmail({
  brand,
  baseUrl,
  kind,
  linkUrl,
  expiresIn,
}: AccountLinkEmailProps) {
  const reset = kind === 'reset';
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={accountLinkSubject(kind)}
      title={accountLinkSubject(kind)}
    >
      <Paragraph brand={brand}>
        An administrator of this service sent this link for the account that
        uses this email address.{' '}
        {reset
          ? 'Use it to choose a new password.'
          : 'Use it to set up how you sign in.'}
      </Paragraph>
      <LinkButton
        brand={brand}
        href={linkUrl}
        label={reset ? 'Choose a new password' : 'Set up my sign-in'}
      />
      <Paragraph brand={brand}>
        The link works once and expires in {expiresIn}. Do not forward this
        email: whoever opens the link can {reset ? 'reset' : 'set up'} the
        account.
      </Paragraph>
      <Paragraph brand={brand}>
        If you did not ask for this, you can safely ignore this email: nothing
        changes until the link is used.
      </Paragraph>
    </EngineMailLayout>
  );
}

export const ACCOUNT_LINK_SETUP_SUBJECT = 'Set up how you sign in';
export const ACCOUNT_LINK_RESET_SUBJECT = 'Reset your password';

/** The subject of the mail for `kind`. */
export function accountLinkSubject(kind: AccountLinkKind): string {
  return kind === 'reset'
    ? ACCOUNT_LINK_RESET_SUBJECT
    : ACCOUNT_LINK_SETUP_SUBJECT;
}
