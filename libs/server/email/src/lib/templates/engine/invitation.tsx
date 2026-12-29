import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, LinkButton, Paragraph } from './layout';

export interface InvitationEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  /** The set-up link, on the realm's auth server. */
  readonly setupUrl: string;
  /** How long the link stays valid, as prose. */
  readonly expiresIn: string;
}

/**
 * The invitation of an account an admin created (#1322; ADR-020 §3 "Emails",
 * ADR-017 Decision 8): the account has no password and no credential, and
 * this mail, sent only to the contact address the admin gave, carries the
 * one-time link that sets it up. No admin sets a password. The mail names no
 * person and no admin: whoever holds the mailbox holds the link. A realm
 * cannot switch it off.
 */
export function InvitationEmail({
  brand,
  baseUrl,
  setupUrl,
  expiresIn,
}: InvitationEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview="An account was created for you"
      title="An account was created for you"
    >
      <Paragraph brand={brand}>
        An administrator created an account for this email address. It has no
        password yet: use this link to set up how you sign in.
      </Paragraph>
      <LinkButton brand={brand} href={setupUrl} label="Set up my account" />
      <Paragraph brand={brand}>
        The link works once and expires in {expiresIn}. Do not forward this
        email: whoever opens the link can set up the account.
      </Paragraph>
      <Paragraph brand={brand}>
        If you did not expect this email, you can safely ignore it: the account
        stays unusable until the link is used.
      </Paragraph>
    </EngineMailLayout>
  );
}

export const INVITATION_SUBJECT = 'An account was created for you';
