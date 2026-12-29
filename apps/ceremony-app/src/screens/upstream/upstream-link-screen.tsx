import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { Button, Heading, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { StepError } from '../sign-in/parts';
import { UPSTREAM_LINK_STEP } from './steps';

/**
 * The `upstream_link` step (#670; ADR-020 §3): an upstream provider proved an
 * identity no account here holds. The page asks whether the person has an
 * account, which they sign in to next to link the provider to it, or starts a
 * new one, offered only while the read's `create` says so. Both are submit
 * buttons of one plain form, and "Cancel" ends the sign-in.
 *
 * A link refused when it would have been written comes back here with its
 * reason (#1081): the page says why, and that nothing was changed, and its
 * only way on is the cancel, since the step then takes no answer.
 *
 * What the server draws names the provider alone. The account at the provider,
 * shortened, is personal data: the sign-in script fills its line in for the
 * browser that proved it, so the person sees which account they link. No
 * account here is ever named, so nobody learns which one the identity could
 * belong to. Without JavaScript that line stays hidden, and
 * the one under it still says to cancel when the account is not theirs.
 */
export function UpstreamLinkScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[UPSTREAM_LINK_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const provider = params.provider.name;
  if (interaction.error !== undefined) {
    return (
      <div className="flex flex-col gap-6">
        <Heading level={1}>
          {t('ceremony.upstream.link.refused.heading')}
        </Heading>
        <StepError
          id="upstream-link-error"
          interaction={interaction}
          text={refusalText(t, interaction.error, provider)}
        />
        <Text tone="muted">
          {t('ceremony.upstream.link.refused.unchanged')}
        </Text>
        <CancelForm interactionId={interactionId} interaction={interaction}>
          <Button type="submit" className="w-full">
            {t('ceremony.upstream.link.refused.leave')}
          </Button>
        </CancelForm>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>
          {params.create
            ? t('ceremony.upstream.link.heading')
            : t('ceremony.upstream.link.heading.existing', { provider })}
        </Heading>
        <Text tone="muted">
          {params.create
            ? t('ceremony.upstream.link.lead', { provider })
            : t('ceremony.upstream.link.lead.existing', { provider })}
        </Text>
        <Text data-personal-line="" hidden>
          {rich('ceremony.upstream.link.account', {
            provider,
            account: () => (
              <strong className="wrap-anywhere" data-personal="account" />
            ),
          })}
        </Text>
        <Text>{t('ceremony.upstream.link.not-yours', { provider })}</Text>
      </div>
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
      >
        <Button
          type="submit"
          name="decision"
          value="link"
          aria-describedby="upstream-link-hint"
          className="w-full"
        >
          {t('ceremony.upstream.link.existing')}
        </Button>
        <Text id="upstream-link-hint" tone="muted" size="sm">
          {t('ceremony.upstream.link.existing.hint', { provider })}
        </Text>
        {params.create ? (
          <Button
            type="submit"
            name="decision"
            value="create"
            variant="outline"
            className="w-full"
          >
            {t('ceremony.upstream.link.create')}
          </Button>
        ) : null}
      </StepForm>
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.upstream.link.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}

/** Why the link was refused, in the person's terms. */
function refusalText(
  t: Translator['t'],
  error: NonNullable<Interaction['error']>,
  provider: string
): string {
  switch (error) {
    case 'already_linked':
      return t('ceremony.upstream.link.error.already-linked', { provider });
    case 'provider_linked':
      return t('ceremony.upstream.link.error.provider-linked', { provider });
    default:
      return t('ceremony.upstream.link.error.account-unavailable');
  }
}
