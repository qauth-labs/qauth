import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../components/console-shell';
import { loadSignedOut } from '../server/pages';

const signedOut = createServerOnlyFn(loadSignedOut);

/**
 * The signed-out page, `/signed-out`: where every signed-in route sends a
 * browser that has no session, and where a sign-out and a failed sign-in
 * end (`?failed=true`, as the router writes it), and where the deletion of the
 * person's own account leads (`?deleted=true`, #692). Its one control starts the
 * sign-in on the realm's sign-in page (`GET /auth/login`). It is a form, not
 * a link: it leads to a route of the server, not a page. A console whose
 * sign-in is not set up says so instead, and offers nothing to click.
 */
export const Route = createFileRoute('/signed-out')({
  validateSearch: (
    search: Record<string, unknown>
  ): { failed?: true; deleted?: true } =>
    search['deleted'] !== undefined
      ? { deleted: true }
      : search['failed'] === undefined
        ? {}
        : { failed: true },
  // Loaded once, on the server: the browser never calls the server-only loader.
  loader: () => signedOut(),
  shouldReload: false,
  head: ({ matches, match }) => {
    const translator = headTranslator(matches);
    const name =
      match.search.deleted === true
        ? translator.t('account.signed-out.deleted.title')
        : translator.t('account.signed-out.title');
    return { meta: [{ title: pageTitle(translator, name) }] };
  },
  component: SignedOutPage,
});

function SignedOutPage() {
  const { t } = useTranslator();
  const { failed, deleted } = Route.useSearch();
  const { signInSetUp } = Route.useLoaderData();
  if (!signInSetUp) {
    return (
      <ConsoleShell>
        <section
          aria-labelledby="signed-out-heading"
          className="flex flex-col gap-4"
        >
          <Heading level={1} id="signed-out-heading">
            {t('account.signed-out.not-set-up.heading')}
          </Heading>
          <Text>{t('account.signed-out.not-set-up.status')}</Text>
          <Text>{t('account.signed-out.not-set-up.explanation')}</Text>
        </section>
      </ConsoleShell>
    );
  }
  return (
    <ConsoleShell>
      <section
        aria-labelledby="signed-out-heading"
        className="flex flex-col gap-4"
      >
        <Heading level={1} id="signed-out-heading">
          {deleted === true
            ? t('account.signed-out.deleted.heading')
            : t('account.signed-out.heading')}
        </Heading>
        {failed === true ? (
          <Alert variant="error">{t('account.signed-out.failed')}</Alert>
        ) : null}
        {deleted === true ? (
          <>
            <Text>{t('account.signed-out.deleted.status')}</Text>
            <Text>{t('account.signed-out.deleted.explanation')}</Text>
          </>
        ) : (
          <>
            <Text>{t('account.signed-out.status')}</Text>
            <Text>{t('account.signed-out.explanation')}</Text>
          </>
        )}
        <form method="get" action="/auth/login">
          <Button type="submit">{t('account.signed-out.sign-in')}</Button>
        </form>
      </section>
    </ConsoleShell>
  );
}
