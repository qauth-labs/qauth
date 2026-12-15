import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import { ConsoleShell, headTranslator, pageTitle } from '../components/console-shell';

/**
 * The signed-out page, `/signed-out`: where every signed-in route sends a
 * browser that has no session, and where a sign-out and a failed sign-in
 * end (`?failed=true`, as the router writes it). Its one control starts the sign-in on the realm's
 * sign-in page (`GET /auth/login`), where the admin confirms with a passkey.
 * It is a form, not a link: it leads to a route of the server, not a page.
 */
export const Route = createFileRoute('/signed-out')({
  validateSearch: (search: Record<string, unknown>): { failed?: true } =>
    search['failed'] === undefined ? {} : { failed: true },
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [{ title: pageTitle(translator, translator.t('admin.signed-out.title')) }],
    };
  },
  component: SignedOutPage,
});

function SignedOutPage() {
  const { t } = useTranslator();
  const { failed } = Route.useSearch();
  return (
    <ConsoleShell>
      <section aria-labelledby="signed-out-heading" className="flex flex-col gap-4">
        <Heading level={1} id="signed-out-heading">
          {t('admin.signed-out.heading')}
        </Heading>
        {failed === true ? <Alert variant="error">{t('admin.signed-out.failed')}</Alert> : null}
        <Text>{t('admin.signed-out.status')}</Text>
        <Text>{t('admin.signed-out.explanation')}</Text>
        <form method="get" action="/auth/login">
          <Button type="submit">{t('admin.signed-out.sign-in')}</Button>
        </form>
      </section>
    </ConsoleShell>
  );
}
