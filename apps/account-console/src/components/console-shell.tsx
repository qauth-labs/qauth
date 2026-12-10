import { AppShell, Text } from '@qauth-labs/ui';
import { SOURCE_LOCALE, type Translator, translatorFor, useTranslator } from '@qauth-labs/ui/i18n';
import { rootRouteId } from '@tanstack/react-router';
import type { ReactNode } from 'react';

/**
 * The account console's page: `libs/ui`'s `AppShell`, phone first (ADR-020
 * §5, criterion 7). The console has no screens yet, so no page passes
 * `navigation`: its sections come with the account API.
 */
export function ConsoleShell({
  children,
  navigation,
}: {
  children: ReactNode;
  navigation?: ReactNode;
}) {
  const { t } = useTranslator();
  // The console's name, in its header and its page titles.
  const name = t('account.name');
  return (
    <AppShell
      layout="phone-first"
      header={
        <Text as="span" className="text-foreground font-semibold">
          {name}
        </Text>
      }
      navigationLabel={name}
      navigation={navigation}
    >
      {children}
    </AppShell>
  );
}

/** A page's title: the page, then the console. */
export function pageTitle(translator: Translator, page: string): string {
  return translator.t('account.page-title', { page, console: translator.t('account.name') });
}

/** What a route's `head` sees of each matched route. */
interface HeadMatch {
  readonly routeId: string;
  readonly loaderData?: unknown;
}

/**
 * The translator of a route's `head`, which renders outside the page's
 * components: the locale the root route loaded for the request
 * (`server/pages.ts`), English while it has loaded none.
 */
export function headTranslator(matches: readonly HeadMatch[]): Translator {
  const root = matches.find((match) => match.routeId === rootRouteId)?.loaderData;
  const locale = (root as { readonly locale?: unknown } | undefined)?.locale;
  return translatorFor(typeof locale === 'string' ? locale : SOURCE_LOCALE);
}
