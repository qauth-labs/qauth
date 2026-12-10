import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import { ConsoleShell, headTranslator, pageTitle } from '../../components/console-shell';

/**
 * The console's start page, `/`, for a signed-in person. No session exists
 * yet, so it never renders: its route redirects first. Its sections come with
 * the account API.
 */
export const Route = createFileRoute('/_signed-in/')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return { meta: [{ title: pageTitle(translator, translator.t('account.overview.title')) }] };
  },
  component: OverviewPage,
});

function OverviewPage() {
  const { t } = useTranslator();
  return (
    <ConsoleShell>
      <Heading level={1}>{t('account.overview.heading')}</Heading>
      <Text>{t('account.overview.body')}</Text>
    </ConsoleShell>
  );
}
