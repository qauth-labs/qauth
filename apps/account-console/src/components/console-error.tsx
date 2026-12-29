import { ErrorPage } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import { ConsoleShell } from './console-shell';

/** The error pages of the account console, each with its own text. */
export type ConsoleErrorKind = 'not-found' | 'unavailable';

export interface ErrorText {
  readonly title: string;
  readonly description: string;
  readonly action: string;
}

/**
 * What each error page says (ADR-020 §3: what happened, what to do, and the
 * trace id), from the message catalog (`account.error.*`) in the page's
 * locale. None names a cause a visitor could use.
 */
export function errorText(
  t: Translator['t'],
  kind: ConsoleErrorKind
): ErrorText {
  switch (kind) {
    case 'not-found':
      return {
        title: t('account.error.not-found.title'),
        description: t('account.error.not-found.description'),
        action: t('account.error.not-found.action'),
      };
    case 'unavailable':
      return {
        title: t('account.error.unavailable.title'),
        description: t('account.error.unavailable.description'),
        action: t('account.error.unavailable.action'),
      };
  }
}

/** The page title of an error page: its heading. */
export function errorTitle(
  translator: Translator,
  kind: ConsoleErrorKind
): string {
  return errorText(translator.t, kind).title;
}

/** One error page of the console: `libs/ui`'s `ErrorPage` in the console's shell. */
export function ConsoleError({
  kind,
  traceId,
}: {
  kind: ConsoleErrorKind;
  traceId: string;
}) {
  const { t } = useTranslator();
  return (
    <ConsoleShell>
      <ErrorPage {...errorText(t, kind)} traceId={traceId} />
    </ConsoleShell>
  );
}
