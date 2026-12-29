import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { useConsoleView } from '../_signed-in';

/**
 * The console's start page, `/`, for a signed-in admin: the realm the pages
 * act on, and whether it is the operator realm.
 */
export const Route = createFileRoute('/_signed-in/')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.overview.title')) },
      ],
    };
  },
  component: OverviewPage,
});

function OverviewPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const realm = view.selected;
  return (
    <ConsoleShell view={view} current="overview">
      <section
        aria-labelledby="overview-heading"
        className="flex flex-col gap-4"
      >
        <Heading level={1} id="overview-heading">
          {t('admin.overview.heading')}
        </Heading>
        <Text>{t('admin.overview.body')}</Text>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-[max-content_1fr]">
          <dt className="text-body font-medium">
            {t('admin.overview.realm-name')}
          </dt>
          <dd className="text-foreground">{realm.name}</dd>
          {realm.issuer === null ? null : (
            <>
              <dt className="text-body font-medium">
                {t('admin.overview.realm-issuer')}
              </dt>
              <dd className="text-foreground break-all">{realm.issuer}</dd>
            </>
          )}
          <dt className="text-body font-medium">
            {t('admin.overview.realm-id')}
          </dt>
          <dd className="text-foreground font-mono break-all">{realm.id}</dd>
        </dl>
        <Text>
          {realm.operator
            ? t('admin.overview.operator')
            : view.operator
              ? t('admin.overview.tenant')
              : t('admin.overview.local')}
        </Text>
      </section>
    </ConsoleShell>
  );
}
