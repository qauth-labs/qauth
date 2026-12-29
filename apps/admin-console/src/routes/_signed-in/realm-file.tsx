import { buttonVariants, Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import { ScreenHeading } from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
  sectionHref,
} from '../../components/console-shell';
import {
  environmentPairOf,
  promotionHref,
  REALM_FILE_DOWNLOAD_PATH,
  REALM_FILE_IMPORT_PATH,
  realmFileName,
} from '../../server/realm-file-path';
import { useConsoleView } from '../_signed-in';

/**
 * The Export screen, `/realm-file` (#707, ADR-020 fork G, ADR-018 §5): the
 * realm the pages act on as a realm file (`urn:qauth:realm-file:v1-rc.0`),
 * a download (`/realm-file/download`, `server/realm-file.ts`). It says what
 * the file holds and what it leaves out: no secret value, no host, key,
 * user or id. From here the admin reviews and imports a file, and, on a
 * realm paired with a sandbox, promotes the sandbox to live.
 */
export const Route = createFileRoute('/_signed-in/realm-file')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.realm-file.title')),
        },
      ],
    };
  },
  component: RealmFilePage,
});

function RealmFilePage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const realm = view.selected;
  const pair = environmentPairOf(view);
  const fileName = realmFileName(realm.name);
  return (
    <ConsoleShell view={view} current="realm-file">
      <section
        aria-labelledby="realm-file-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="realm-file-heading"
          heading={t('admin.realm-file.heading')}
          body={t('admin.realm-file.body', { realm: realm.name })}
        />
        <section
          aria-labelledby="realm-file-holds-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="realm-file-holds-heading">
            {t('admin.realm-file.holds.heading')}
          </Heading>
          <ul className="text-body flex list-disc flex-col gap-1 ps-5">
            <li>{t('admin.realm-file.holds.policies')}</li>
            <li>{t('admin.realm-file.holds.clients')}</li>
            <li>{t('admin.realm-file.holds.catalog')}</li>
            <li>{t('admin.realm-file.holds.providers')}</li>
          </ul>
        </section>
        <section
          aria-labelledby="realm-file-leaves-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="realm-file-leaves-heading">
            {t('admin.realm-file.leaves.heading')}
          </Heading>
          <ul className="text-body flex list-disc flex-col gap-1 ps-5">
            <li>{t('admin.realm-file.leaves.secrets')}</li>
            <li>{t('admin.realm-file.leaves.hosts-keys')}</li>
            <li>{t('admin.realm-file.leaves.users')}</li>
            <li>{t('admin.realm-file.leaves.ids')}</li>
            <li>{t('admin.realm-file.leaves.clients')}</li>
          </ul>
          <div>
            <a
              href={sectionHref(REALM_FILE_DOWNLOAD_PATH, view)}
              download={fileName}
              className={buttonVariants({ variant: 'default' })}
              data-realm-file-download=""
            >
              {t('admin.realm-file.download', { file: fileName })}
            </a>
          </div>
        </section>
        <section
          aria-labelledby="realm-file-import-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="realm-file-import-heading">
            {t('admin.realm-file.import-section.heading')}
          </Heading>
          <Text>{t('admin.realm-file.import-section.body')}</Text>
          <ul className="flex flex-col gap-2">
            <li>
              <Link href={sectionHref(REALM_FILE_IMPORT_PATH, view)}>
                {t('admin.realm-file.import-section.file')}
              </Link>
            </li>
            {pair === null ? null : (
              <li>
                <Link href={promotionHref(pair.live.id)}>
                  {t('admin.realm-file.import-section.promote', {
                    sandbox: pair.sandbox.name,
                    live: pair.live.name,
                  })}
                </Link>
              </li>
            )}
          </ul>
        </section>
      </section>
    </ConsoleShell>
  );
}
