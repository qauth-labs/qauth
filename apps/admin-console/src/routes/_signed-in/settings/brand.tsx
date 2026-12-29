import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ListFailureNotice,
  ScreenHeading,
} from '../../../components/administration';
import { BrandScreen } from '../../../components/brand-settings';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../../components/console-shell';
import { loadBrandLogos } from '../../../server/brand-logo';
import { loadRealmPolicies } from '../../../server/realm-settings';
import { useConsoleView } from '../../_signed-in';

const realmPolicies = createServerOnlyFn(loadRealmPolicies);
const brandLogos = createServerOnlyFn(loadBrandLogos);

/**
 * The brand page, `/settings/brand` (#695): the logos, colours, font, dark mode, footer links and
 * per-locale strings of the realm's sign-in pages. Every change is a write: no passkey.
 */
export const Route = createFileRoute('/_signed-in/settings/brand')({
  loader: async () => {
    const [policies, logos] = await Promise.all([
      realmPolicies(),
      brandLogos(),
    ]);
    return { policies, logos };
  },
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.brand.title')) },
      ],
    };
  },
  component: Page,
});

function Page() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const { policies: data, logos } = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="settings-brand">
      <section
        aria-labelledby="settings-brand-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-brand-heading"
          heading={t('admin.brand.heading')}
          body={t('admin.brand.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <BrandScreen data={data} view={view} logos={logos} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realm-settings.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}
