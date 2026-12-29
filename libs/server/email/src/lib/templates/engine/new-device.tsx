import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/** The subject of the notice. */
export const NEW_DEVICE_SUBJECT = 'A new device signed in to your account';

export interface NewDeviceEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  /** The browser and system the sign-in named, such as `Firefox on Linux`; absent when unknown. */
  readonly device?: string;
}

/**
 * "A new device signed in to your account" (#693; ADR-020 §3, Emails): a
 * sign-in from a browser the account had not been used in before, as the
 * device recognition of #689 tells it. A realm may switch it off. It names
 * the device from a fixed list of browsers and systems, never the words the
 * browser sent, and carries no secret.
 */
export function NewDeviceEmail({
  brand,
  baseUrl,
  device,
}: NewDeviceEmailProps) {
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={NEW_DEVICE_SUBJECT}
      title={NEW_DEVICE_SUBJECT}
    >
      <Paragraph brand={brand}>
        The account that uses this email address was just signed in to from a
        browser it had not been used in before
        {device === undefined ? '' : `: ${device}`}. Clearing a browser’s
        cookies or using a private window does this too.
      </Paragraph>
      <Paragraph brand={brand}>
        If this was you, there is nothing else to do. If it was not, someone
        else can sign in to your account: choose &quot;Forgot password&quot; on
        the sign-in page to set a new password, and tell the administrator of
        this service.
      </Paragraph>
    </EngineMailLayout>
  );
}
