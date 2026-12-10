import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import { ConsoleShell, headTranslator, pageTitle } from '../components/console-shell';

/**
 * The signed-out page, `/signed-out`: where every protected route sends a
 * browser that has no session (`src/session.ts`). Sign-in comes with the
 * sessions area; until then the page says so, and offers nothing to click.
 */
export const Route = createFileRoute('/signed-out')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [{ title: pageTitle(translator, translator.t('account.signed-out.title')) }],
    };
  },
  component: SignedOutPage,
});

function SignedOutPage() {
  const { t } = useTranslator();
  return (
    <ConsoleShell>
      <section aria-labelledby="signed-out-heading" className="flex flex-col gap-4">
        <Heading level={1} id="signed-out-heading">
          {t('account.signed-out.heading')}
        </Heading>
        <Text>{t('account.signed-out.status')}</Text>
        <Text>{t('account.signed-out.explanation')}</Text>
      </section>
    </ConsoleShell>
  );
}
