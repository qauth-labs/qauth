import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/**
 * The wallet notices to the account's owner (#1507; ADR-017 Decision 8,
 * ADR-020 §3): a wallet credential was linked to the account, or the owner
 * removed one. As the upstream account notices, they carry no secret and
 * no link of their own, and a realm cannot switch them off. One an administrator removed is
 * `admin_account_change`.
 */

export interface WalletCredentialEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
}

/** "A wallet was linked to your account". */
export function WalletLinkedEmail({
  brand,
  baseUrl,
}: WalletCredentialEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview="A wallet credential can now sign in to your account"
      title="A wallet was linked"
    >
      <Paragraph brand={brand}>
        A credential from a digital wallet was just linked to the account that
        uses this email address. From now on, presenting it also signs in to
        this account.
      </Paragraph>
      <Paragraph brand={brand}>
        If this was not you, someone signed in to your account: change your
        password, and tell the administrator of this service at once, who can
        remove the wallet.
      </Paragraph>
    </EngineMailLayout>
  );
}

/** "A wallet was removed from your account". */
export function WalletUnlinkedEmail({
  brand,
  baseUrl,
}: WalletCredentialEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview="A wallet credential no longer signs in to your account"
      title="A wallet was removed"
    >
      <Paragraph brand={brand}>
        A wallet credential linked to the account that uses this email address
        was just removed. Presenting it no longer signs in to this account.
      </Paragraph>
      <Paragraph brand={brand}>
        If this was not you, someone signed in to your account: change your
        password, and tell the administrator of this service at once.
      </Paragraph>
    </EngineMailLayout>
  );
}

export const WALLET_LINKED_SUBJECT = 'A wallet was linked to your account';
export const WALLET_UNLINKED_SUBJECT = 'A wallet was removed from your account';
