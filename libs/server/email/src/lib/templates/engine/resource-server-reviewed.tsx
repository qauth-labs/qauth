import * as React from 'react';

import type { MailBrand } from '../../engine-mail/brand';
import { EngineMailLayout, Paragraph } from './layout';

/** What an administrator decided about a resource server a developer registered. */
export type ResourceServerReview = 'approved' | 'rejected';

export interface ResourceServerReviewedEmailProps {
  readonly brand: MailBrand;
  readonly baseUrl: string;
  readonly outcome: ResourceServerReview;
}

/** The subject of the notice for each outcome. */
export const RESOURCE_SERVER_REVIEWED_SUBJECTS: Readonly<
  Record<ResourceServerReview, string>
> = Object.freeze({
  approved: 'Your resource server was approved',
  rejected: 'Your resource server was not approved',
});

/**
 * The notice that an administrator approved or rejected a resource server
 * (an MCP server, say) the developer registered in the developer portal
 * (#605; ADR-020 §3). It carries no link and no secret, and does not spell
 * out the resource indicator, a URL the developer chose, which a mail client
 * would turn into a link off the realm's host: the developer portal lists
 * which one it is. A realm cannot switch it off: it answers the developer's
 * own request.
 */
export function ResourceServerReviewedEmail({
  brand,
  baseUrl,
  outcome,
}: ResourceServerReviewedEmailProps) {
  const subject = RESOURCE_SERVER_REVIEWED_SUBJECTS[outcome];
  return (
    <EngineMailLayout
      brand={brand}
      baseUrl={baseUrl}
      preview={subject}
      title={subject}
    >
      <Paragraph brand={brand}>
        {outcome === 'approved'
          ? 'An administrator of this service approved a resource server you registered. The developer portal lists it with its new status.'
          : 'An administrator of this service did not approve a resource server you registered. The developer portal lists it with its new status.'}
      </Paragraph>
      <Paragraph brand={brand}>
        {outcome === 'approved'
          ? 'Clients can now get access tokens for it, with the scopes it defines.'
          : 'No access token is issued for it. You can change it and submit it again, or delete it.'}
      </Paragraph>
    </EngineMailLayout>
  );
}
