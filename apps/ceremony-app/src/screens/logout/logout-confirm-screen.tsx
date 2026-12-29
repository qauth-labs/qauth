import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { asciiHost } from '../consent/display';
import type { ScreenProps } from '../registry';

/**
 * The confirmation of an RP-initiated logout (#708; ADR-020 §3, ADR-019
 * Decisions 3 and 4): "Sign out of this account?".
 *
 * - Under the heading, who asked: the app by the domain the server verified
 *   for it (a Client ID Metadata Document's, or one an admin registered), in
 *   its ASCII form; else that an app asked; else, when the request named no
 *   app, that a sign-out was asked for. The name an app gives itself is never
 *   shown here: on this page it would stand alone (ADR-019 Decision 6).
 * - Which account is personal data: the line that names it is rendered
 *   hidden, and the page's script (`enhance/sign-out.js`) fills it in from
 *   the personal read, as the consent's does.
 * - "Sign out", "Sign out of all accounts on this browser" and "Stay signed
 *   in": three submit buttons of one form, which posts the step's CSRF value
 *   and works without JavaScript. The page cannot tell without JavaScript
 *   how many accounts are signed in, so it draws "all accounts" and the
 *   script hides it when the read lists one account: on a browser with one,
 *   both buttons sign out the same account.
 */
export function LogoutConfirmScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t, rich } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.logout.heading')}</Heading>
        <AskedBy client={interaction.client} />
        <Text data-personal-line="" hidden>
          {rich('ceremony.logout.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
      </div>
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-3"
      >
        <Button type="submit" name="decision" value="logout">
          {t('ceremony.logout.sign-out')}
        </Button>
        <Button
          type="submit"
          name="decision"
          value="logout_all"
          variant="outline"
          data-all-accounts=""
        >
          {t('ceremony.logout.sign-out-all')}
        </Button>
        <Button type="submit" name="decision" value="stay" variant="outline">
          {t('ceremony.logout.stay')}
        </Button>
      </StepForm>
    </div>
  );
}

/** Who asked for the sign-out: the verified domain alone names the app. */
function AskedBy({ client }: { readonly client: ClientDisplay | undefined }) {
  const { t, rich } = useTranslator();
  if (client === undefined) {
    return <Text tone="muted">{t('ceremony.logout.asked')}</Text>;
  }
  const verified = client.kind === 'cimd' || client.kind === 'admin_registered';
  const host = verified ? client.verifiedDomain?.host : undefined;
  if (host === undefined) {
    return <Text tone="muted">{t('ceremony.logout.asked-by-app')}</Text>;
  }
  return (
    <Text tone="muted" data-client-lead="verified">
      {rich('ceremony.logout.asked-by-domain', {
        host: () => (
          <strong className="text-foreground wrap-anywhere">
            {asciiHost(host)}
          </strong>
        ),
      })}
    </Text>
  );
}
