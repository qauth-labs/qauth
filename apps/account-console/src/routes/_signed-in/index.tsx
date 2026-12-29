import { Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import {
  headTranslator,
  pageTitle,
  sectionName,
  SECTIONS,
} from '../../components/console-shell';
import { type SectionId, sectionIntro } from '../../components/section';

/**
 * The console's start page, `/`: what the console is for, and each section
 * with its line, as links. The navigation above lists the same sections; on a
 * phone this page is where a person starts.
 */
export const Route = createFileRoute('/_signed-in/')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('account.overview.title')),
        },
      ],
    };
  },
  component: OverviewPage,
});

function OverviewPage() {
  const { t } = useTranslator();
  const sections = SECTIONS.filter(
    (section): section is { readonly id: SectionId; readonly path: string } =>
      section.id !== 'overview'
  );
  return (
    <div className="flex flex-col gap-4">
      <Heading level={1}>{t('account.overview.heading')}</Heading>
      <Text>{t('account.overview.body')}</Text>
      <ul className="flex flex-col gap-3">
        {sections.map((section) => (
          <li key={section.id} className="flex flex-col gap-1">
            <Link href={section.path} className="font-semibold">
              {sectionName(t, section.id)}
            </Link>
            <Text size="sm" tone="muted">
              {sectionIntro(t, section.id)}
            </Text>
          </li>
        ))}
      </ul>
    </div>
  );
}
