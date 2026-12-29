import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { safeLink } from '../../brand';

/**
 * The line of the sign-up start that links the realm's terms of service, the
 * one thing 1.0 does with terms (ADR-020 §3: "the sign-up page only links to
 * the terms"; terms acceptance comes in 1.x). The link is the brand block's
 * `links.terms`, as the page shell's footer writes it: an `http` or `https`
 * URL, or no line at all.
 */
export function TermsLine({
  interaction,
}: {
  readonly interaction: Pick<Interaction, 'brand'>;
}) {
  const { rich } = useTranslator();
  const href = safeLink(interaction.brand?.links?.terms);
  if (href === undefined) return null;
  return (
    <Text size="sm" tone="muted">
      {rich('ceremony.sign-up.terms', {
        terms: (chunks) => <Link href={href}>{chunks}</Link>,
      })}
    </Text>
  );
}
