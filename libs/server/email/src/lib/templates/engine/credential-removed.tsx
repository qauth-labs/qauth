import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/**
 * The removal notices (#844; ADR-020 §3 "Emails"): a passkey was removed from
 * the account, or its authenticator app was, by its owner or an admin. They
 * carry no secret and no link of their own, and a realm cannot switch them
 * off: they are about a credential. A removal needs a sign-in from the last five minutes
 * with the account's strongest factor, or with a recovery code in place of a
 * lost one, so each says what a person who did not do it does.
 */

export interface CredentialRemovedEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  /**
   * Who removed it, when it was not the owner: an
   * administrator of this service (#1323).
   */
  readonly by?: 'admin';
}

/** What to do for a person who did not act: someone signed in to the account. */
function NotYou({
  brand,
  by,
}: {
  readonly brand: MailBrand;
  readonly by?: 'admin';
}) {
  if (by === 'admin') {
    return (
      <Paragraph brand={brand}>
        If you did not ask for this, tell the administrator of this service at
        once.
      </Paragraph>
    );
  }
  return (
    <Paragraph brand={brand}>
      If this was not you, someone was able to sign in to your account: tell the
      administrator of this service at once, and if you use a password, choose
      &quot;Forgot password&quot; on the sign-in page to set a new one.
    </Paragraph>
  );
}

/**
 * "A passkey was removed from your account". With `by: 'admin'` (#1323) it
 * says an administrator of this service removed it, not the owner.
 */
export function PasskeyRemovedEmail({
  brand,
  baseUrl,
  by,
}: CredentialRemovedEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview="A passkey was removed from your account"
      title="A passkey was removed"
    >
      <Paragraph brand={brand}>
        {by === 'admin'
          ? 'An administrator of this service just removed a passkey from the account that uses this email address.'
          : 'A passkey was just removed from the account that uses this email address, on its account page.'}{' '}
        That passkey no longer signs in to the account.
      </Paragraph>
      <NotYou brand={brand} by={by} />
    </EngineMailLayout>
  );
}

export const PASSKEY_REMOVED_SUBJECT =
  'A passkey was removed from your account';

/**
 * "The authenticator app was removed from your account". With `by: 'admin'`
 * (#1323) it says an administrator of this service removed it.
 */
export function TotpRemovedEmail({
  brand,
  baseUrl,
  by,
}: CredentialRemovedEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview="The authenticator app was removed from your account"
      title="The authenticator app was removed"
    >
      <Paragraph brand={brand}>
        {by === 'admin'
          ? 'An administrator of this service just removed the authenticator app from the account that uses this email address.'
          : 'The authenticator app was just removed from the account that uses this email address, on its account page.'}{' '}
        Signing in to the account no longer asks for a code from it.
      </Paragraph>
      <NotYou brand={brand} by={by} />
    </EngineMailLayout>
  );
}

export const TOTP_REMOVED_SUBJECT =
  'The authenticator app was removed from your account';
