import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ListFailureNotice,
  ScreenHeading,
} from '../../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../../components/console-shell';
import { UserProfileScreen } from '../../../components/user-profile-settings';
import { loadUserProfileSettings } from '../../../server/user-profile';
import { useConsoleView } from '../../_signed-in';

const userProfileSettings = createServerOnlyFn(loadUserProfileSettings);

/**
 * The user profile page, `/settings/user-profile` (#697): the fields a realm's accounts have
 * beyond their identifiers, and who edits each. Every change is a write.
 */
export const Route = createFileRoute('/_signed-in/settings/user-profile')({
  loader: () => userProfileSettings(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.user-profile.title')
          ),
        },
      ],
    };
  },
  component: Page,
});

function Page() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="settings-user-profile">
      <section
        aria-labelledby="settings-user-profile-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="settings-user-profile-heading"
          heading={t('admin.user-profile.heading')}
          body={t('admin.user-profile.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <UserProfileScreen data={data} view={view} />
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
