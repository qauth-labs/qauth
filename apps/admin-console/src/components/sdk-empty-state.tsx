import { CopyField, Heading, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { snippetsFor, type SnippetValues } from '@qauth-labs/ui/sdk-snippets';
import { useId } from 'react';

/** The admin console's screens that show SDK code while they list nothing. */
export type EmptyStateScreen = 'ADM-16' | 'UPS-07';

function heading(screen: EmptyStateScreen, t: Translator['t']): string {
  return screen === 'ADM-16'
    ? t('admin.empty-state.clients.heading')
    : t('admin.empty-state.providers.heading');
}

function body(screen: EmptyStateScreen, t: Translator['t']): string {
  return screen === 'ADM-16'
    ? t('admin.empty-state.clients.body')
    : t('admin.empty-state.providers.body');
}

/**
 * The empty state of the realm's client list (ADM-16) and upstream provider
 * list (UPS-07): the next step, and the SDK code to copy (ADR-020 §5,
 * criterion 4). The snippets come from `@qauth-labs/ui/sdk-snippets`, the file
 * the developer portal's first-client screen (DEV-01) shows too; `values`
 * fills in what the console knows, such as the realm's issuer and id.
 *
 * The client screens (#701) and the upstream provider screens render it when
 * their list is empty.
 */
export function SdkEmptyState({
  screen,
  values,
}: {
  readonly screen: EmptyStateScreen;
  readonly values?: SnippetValues;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-4">
      <Heading level={2} id={headingId}>
        {heading(screen, t)}
      </Heading>
      <Text>{body(screen, t)}</Text>
      {snippetsFor(screen, values).map((snippet) => (
        <div key={snippet.id} className="flex flex-col gap-3">
          <CopyField
            label={t('ui.sdk-snippet.install', {
              package: snippet.packageName,
            })}
            value={snippet.install}
          />
          <CopyField
            label={t('ui.sdk-snippet.code', { package: snippet.packageName })}
            value={snippet.code}
            multiline
          />
          <a
            href={snippet.guide}
            className="text-primary-text text-sm underline-offset-4 hover:underline"
          >
            {t('ui.sdk-snippet.guide', { package: snippet.packageName })}
          </a>
        </div>
      ))}
    </section>
  );
}
