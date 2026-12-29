import { Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { ConsoleShell } from './console-shell';

/** The page in front of a signed-in page that another site opened: what it is, and the link on. */
export function ConsoleArrival({ href }: { readonly href: string }) {
  const { t } = useTranslator();
  return (
    <ConsoleShell>
      <section
        aria-labelledby="arrival-heading"
        className="flex flex-col gap-4"
      >
        <Heading level={1} id="arrival-heading">
          {t('admin.arrival.title')}
        </Heading>
        <Text>{t('admin.arrival.body')}</Text>
        <p>
          <Link href={href}>{t('admin.arrival.continue')}</Link>
        </p>
      </section>
    </ConsoleShell>
  );
}
