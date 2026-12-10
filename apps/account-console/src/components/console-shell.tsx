import { AppShell, Text } from '@qauth-labs/ui';
import type { ReactNode } from 'react';

/** The console's name, in its header and its page titles. */
export const CONSOLE_NAME = 'Account';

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
  return (
    <AppShell
      layout="phone-first"
      header={
        <Text as="span" className="text-foreground font-semibold">
          {CONSOLE_NAME}
        </Text>
      }
      navigationLabel={CONSOLE_NAME}
      navigation={navigation}
    >
      {children}
    </AppShell>
  );
}

/** A page's title: the page, then the console. */
export function pageTitle(page: string): string {
  return `${page} · ${CONSOLE_NAME}`;
}
